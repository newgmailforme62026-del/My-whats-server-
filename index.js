import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import pino from 'pino';
import QRCode from 'qrcode';
import makeWASocket, {
  DisconnectReason,
  fetchLatestBaileysVersion,
  useMultiFileAuthState,
  downloadMediaMessage,
  extractMessageContent,
} from '@whiskeysockets/baileys';

const PORT = Number(process.env.PORT || 3000);
const WEBHOOK_URL = (process.env.WEBHOOK_URL || '').trim();
const BRIDGE_SECRET = (process.env.BRIDGE_SECRET || '').trim();
const AUTH_ROOT = path.resolve(process.env.AUTH_DIR || './auth');
const MAX_MEDIA_BYTES = 15 * 1024 * 1024;
const SENT_IDS_MAX = 500;
const CONTACTS_MAX = 5000;

const logger = pino({ level: process.env.LOG_LEVEL || 'warn' });
const app = express();
app.use(express.json({ limit: '25mb' }));

if (!fs.existsSync(AUTH_ROOT)) {
  fs.mkdirSync(AUTH_ROOT, { recursive: true });
}

// ---------- Helpers ----------
function sanitizeSessionId(raw) {
  const s = String(raw || 'admin').trim();
  return /^[a-zA-Z0-9_-]{1,64}$/.test(s) ? s : 'admin';
}

function getSessionDir(sessionId) {
  return path.join(AUTH_ROOT, sanitizeSessionId(sessionId));
}

function stripMimeParams(mime) {
  return String(mime || '').split(';')[0].trim().toLowerCase();
}

function safeEqual(a, b) {
  const bufA = Buffer.from(String(a || ''));
  const bufB = Buffer.from(String(b || ''));
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function requireBridgeAuth(req, res, next) {
  if (!BRIDGE_SECRET) return next();
  const hSecret = String(req.headers['x-bridge-secret'] || req.headers['x-webhook-secret'] || '').trim();
  const auth = String(req.headers.authorization || '').trim();
  const bearer = auth.toLowerCase().startsWith('bearer ') ? auth.slice(7).trim() : '';
  const provided = hSecret || bearer;
  if (!provided || !safeEqual(provided, BRIDGE_SECRET)) {
    return res.status(401).json({ ok: false, error: 'Unauthorized' });
  }
  return next();
}

function normalizeTargetJid(raw) {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return '';
  if (trimmed.includes('@')) return trimmed;
  const digits = trimmed.replace(/\D/g, '');
  return digits ? `${digits}@s.whatsapp.net` : '';
}

function addSentId(session, id) {
  if (!id) return;
  if (session.sentBotIds.size >= SENT_IDS_MAX) {
    const first = session.sentBotIds.values().next().value;
    if (first) session.sentBotIds.delete(first);
  }
  session.sentBotIds.add(id);
}

function rememberContact(session, jid, name) {
  const cleanJid = normalizeTargetJid(jid);
  if (!cleanJid || cleanJid === 'status@broadcast' || cleanJid.endsWith('@broadcast')) return;
  const isGroup = cleanJid.endsWith('@g.us');
  const phone = isGroup ? cleanJid.split('@')[0] : cleanJid.split('@')[0].split(':')[0].replace(/\D/g, '');
  if (!phone) return;
  const existing = session.contacts.get(cleanJid);
  if (existing) {
    if (name && !existing.name) existing.name = String(name).trim().slice(0, 80);
    return;
  }
  if (session.contacts.size >= CONTACTS_MAX) {
    const first = session.contacts.keys().next().value;
    if (first) session.contacts.delete(first);
  }
  session.contacts.set(cleanJid, {
    jid: cleanJid,
    phone,
    ...(name ? { name: String(name).trim().slice(0, 80) } : {}),
    ...(isGroup ? { isGroup: true } : {}),
  });
}

async function postWebhook(payload) {
  if (!WEBHOOK_URL) return null;
  const headers = { 'Content-Type': 'application/json' };
  if (BRIDGE_SECRET) {
    headers['x-bridge-secret'] = BRIDGE_SECRET;
    headers.Authorization = `Bearer ${BRIDGE_SECRET}`;
  }
  try {
    const res = await fetch(WEBHOOK_URL, {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
    });
    const text = await res.text().catch(() => '');
    try {
      return text ? JSON.parse(text) : { ok: res.ok };
    } catch {
      return { ok: res.ok };
    }
  } catch (err) {
    console.error('[Bridge] Webhook call failed:', err?.message || err);
    return null;
  }
}

async function backupCredsToWebhook(session) {
  const credsPath = path.join(getSessionDir(session.id), 'creds.json');
  if (!fs.existsSync(credsPath)) return;
  try {
    const raw = fs.readFileSync(credsPath);
    const hash = crypto.createHash('sha256').update(raw).digest('hex');
    if (hash === session.lastBackupHash) return;
    session.lastBackupHash = hash;
    await postWebhook({
      event: 'auth.backup',
      sessionId: session.id,
      credsBase64: raw.toString('base64'),
    });
  } catch (err) {
    console.error(`[Bridge:${session.id}] Backup error:`, err?.message || err);
  }
}

function scheduleBackup(session) {
  if (session.backupTimer) clearTimeout(session.backupTimer);
  session.backupTimer = setTimeout(() => backupCredsToWebhook(session), 1500);
}

async function tryRestoreCredsFromWebhook(sessionId) {
  const dir = getSessionDir(sessionId);
  const credsPath = path.join(dir, 'creds.json');
  if (fs.existsSync(credsPath)) return true;

  const data = await postWebhook({ event: 'auth.restore', sessionId });
  if (data?.ok && data.credsBase64) {
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(credsPath, Buffer.from(data.credsBase64, 'base64'));
    console.log(`[Bridge:${sessionId}] Restored creds.json from webhook backup.`);
    return true;
  }
  return false;
}

function extractTextAndMediaInfo(rawMsg) {
  const content = extractMessageContent(rawMsg);
  if (!content) return { text: '', mediaNode: null, mediaMeta: null };

  const text =
    content.conversation ||
    content.extendedTextMessage?.text ||
    content.imageMessage?.caption ||
    content.videoMessage?.caption ||
    content.documentMessage?.caption ||
    '';

  if (content.imageMessage) {
    return {
      text,
      mediaNode: content.imageMessage,
      mediaMeta: {
        kind: 'image',
        mimeType: stripMimeParams(content.imageMessage.mimetype || 'image/jpeg'),
        isSticker: false,
      },
    };
  }
  if (content.stickerMessage) {
    return {
      text,
      mediaNode: content.stickerMessage,
      mediaMeta: {
        kind: 'image',
        mimeType: stripMimeParams(content.stickerMessage.mimetype || 'image/webp'),
        isSticker: true,
        isAnimated: Boolean(content.stickerMessage.isAnimated),
      },
    };
  }
  if (content.videoMessage) {
    return {
      text,
      mediaNode: content.videoMessage,
      mediaMeta: {
        kind: 'video',
        mimeType: stripMimeParams(content.videoMessage.mimetype || 'video/mp4'),
        isSticker: false,
      },
    };
  }
  if (content.audioMessage) {
    return {
      text,
      mediaNode: content.audioMessage,
      mediaMeta: {
        kind: 'audio',
        mimeType: stripMimeParams(content.audioMessage.mimetype || 'audio/ogg'),
        isSticker: false,
      },
    };
  }
  return { text, mediaNode: null, mediaMeta: null };
}

// ---------- Multi-Session Manager ----------
const sessions = new Map();

function getOrCreateSession(rawId) {
  const id = sanitizeSessionId(rawId);
  let session = sessions.get(id);
  if (!session) {
    session = {
      id,
      sock: null,
      status: 'disconnected',
      qr: null,
      pairingCode: null,
      pairingActiveUntil: 0,
      phone: null,
      starting: false,
      closingForReset: false,
      backupTimer: null,
      lastBackupHash: null,
      sentBotIds: new Set(),
      contacts: new Map(),
    };
    sessions.set(id, session);
  }
  return session;
}

async function startSession(rawId, options = { allowRestore: true }) {
  const session = getOrCreateSession(rawId);
  if (session.starting) return session;
  if (session.sock && session.status === 'connected') return session;

  session.starting = true;
  session.closingForReset = false;
  session.status = 'connecting';

  try {
    if (options.allowRestore) {
      await tryRestoreCredsFromWebhook(session.id);
    }

    const dir = getSessionDir(session.id);
    fs.mkdirSync(dir, { recursive: true });
    const { state, saveCreds } = await useMultiFileAuthState(dir);
    const { version } = await fetchLatestBaileysVersion();

    const sock = makeWASocket({
      version,
      auth: state,
      logger,
      printQRInTerminal: false,
      browser: ['Chrome (Linux)', 'Chrome', '128.0.0'],
      markOnlineOnConnect: false,
      syncFullHistory: false,
    });

    session.sock = sock;

    sock.ev.on('creds.update', async () => {
      await saveCreds();
      scheduleBackup(session);
    });

    sock.ev.on('contacts.upsert', (list) => {
      for (const c of list || []) {
        if (c?.id) rememberContact(session, c.id, c.name || c.notify || c.verifiedName);
      }
    });

    sock.ev.on('contacts.update', (list) => {
      for (const c of list || []) {
        if (c?.id) rememberContact(session, c.id, c.name || c.notify);
      }
    });

    sock.ev.on('chats.upsert', (list) => {
      for (const c of list || []) {
        if (c?.id) rememberContact(session, c.id, c.name || c.subject);
      }
    });

    sock.ev.on('connection.update', async (update) => {
      const { connection, lastDisconnect, qr } = update;

      if (qr) {
        // Keep pairing-code UI stable when user requested pairing code recently
        if (Date.now() > session.pairingActiveUntil) {
          try {
            session.qr = await QRCode.toDataURL(qr);
          } catch {
            session.qr = qr;
          }
          session.status = 'qr_ready';
        }
      }

      if (connection === 'open') {
        session.status = 'connected';
        session.qr = null;
        session.pairingCode = null;
        session.pairingActiveUntil = 0;
        const meId = sock.user?.id || '';
        session.phone = meId ? meId.split('@')[0].split(':')[0].replace(/\D/g, '') : null;
        console.log(`[Bridge:${session.id}] Connected as ${session.phone || 'unknown'}`);
        scheduleBackup(session);
        await postWebhook({
          event: 'connection.update',
          sessionId: session.id,
          status: 'connected',
          phone: session.phone || undefined,
        });
      }

      if (connection === 'close') {
        const code = lastDisconnect?.error?.output?.statusCode;
        const isLoggedOut = code === DisconnectReason.loggedOut;
        const intentional = session.closingForReset;
        session.sock = null;
        session.qr = null;

        if (isLoggedOut || intentional) {
          session.status = isLoggedOut ? 'logged_out' : 'disconnected';
          session.phone = null;
          session.pairingCode = null;
          session.lastBackupHash = null;
          if (isLoggedOut) {
            fs.rmSync(getSessionDir(session.id), { recursive: true, force: true });
            await postWebhook({
              event: 'connection.update',
              sessionId: session.id,
              status: 'logged_out',
              reason: 'baileys_logged_out',
            });
          }
        } else {
          session.status = 'reconnecting';
          setTimeout(() => startSession(session.id, { allowRestore: false }), 2500);
        }
      }
    });

    sock.ev.on('messages.upsert', async ({ messages, type }) => {
      if (type !== 'notify' && type !== 'append') return;
      for (const msg of messages || []) {
        if (!msg?.message || !msg.key?.remoteJid) continue;
        const remoteJid = msg.key.remoteJid;
        if (remoteJid === 'status@broadcast') continue;

        const msgId = msg.key.id || '';
        // Skip our own AI replies to avoid loops, BUT forward real owner fromMe messages (@my ai / @خلاص)
        if (msg.key.fromMe && session.sentBotIds.has(msgId)) continue;

        const isGroup = remoteJid.endsWith('@g.us');
        if (!msg.key.fromMe && !isGroup) {
          rememberContact(session, remoteJid, msg.pushName);
        }

        const { text, mediaNode, mediaMeta } = extractTextAndMediaInfo(msg.message);
        if (!text && !mediaMeta) continue;

        let mediaPayload = undefined;
        if (mediaNode && mediaMeta) {
          try {
            const buf = await downloadMediaMessage(
              msg,
              'buffer',
              {},
              { logger, reuploadRequest: sock.updateMediaMessage }
            );
            if (buf && buf.length > 0 && buf.length <= MAX_MEDIA_BYTES) {
              mediaPayload = {
                ...mediaMeta,
                base64Data: buf.toString('base64'),
              };
            }
          } catch (err) {
            console.warn(`[Bridge:${session.id}] Media download skipped:`, err?.message || err);
          }
        }

        if (!text && !mediaPayload) continue;

        await postWebhook({
          sessionId: session.id,
          from: remoteJid,
          participant: msg.key.participant || undefined,
          message: text,
          messageId: msgId || undefined,
          fromMe: Boolean(msg.key.fromMe),
          pushName: msg.pushName || undefined,
          isGroup,
          key: {
            remoteJid,
            participant: msg.key.participant || undefined,
            id: msgId || undefined,
            fromMe: Boolean(msg.key.fromMe),
          },
          ...(mediaPayload ? { media: mediaPayload } : {}),
        });
      }
    });
  } catch (err) {
    console.error(`[Bridge:${session.id}] Start error:`, err?.message || err);
    session.status = 'disconnected';
  } finally {
    session.starting = false;
  }

  return session;
}

async function destroySession(rawId, wipeAuth = false) {
  const session = getOrCreateSession(rawId);
  session.closingForReset = true;
  if (session.backupTimer) {
    clearTimeout(session.backupTimer);
    session.backupTimer = null;
  }
  if (session.sock) {
    try {
      if (wipeAuth) await session.sock.logout();
    } catch {}
    try {
      session.sock.end(new Error('session_reset'));
    } catch {}
    session.sock = null;
  }
  session.status = 'disconnected';
  session.qr = null;
  session.pairingCode = null;
  session.pairingActiveUntil = 0;
  session.phone = null;
  if (wipeAuth) {
    session.lastBackupHash = null;
    fs.rmSync(getSessionDir(session.id), { recursive: true, force: true });
    await postWebhook({
      event: 'connection.update',
      sessionId: session.id,
      status: 'disconnected',
      reason: 'manual_reset_or_logout',
    });
  }
}

async function getSessionGroups(session) {
  if (!session.sock || session.status !== 'connected') return [];
  try {
    const map = await session.sock.groupFetchAllParticipating();
    return Object.values(map || {}).map((g) => ({
      jid: g.id,
      phone: String(g.id || '').split('@')[0],
      name: g.subject || undefined,
      isGroup: true,
    }));
  } catch {
    return [];
  }
}

// ---------- Routes ----------
app.get('/health', (_req, res) => {
  res.json({ ok: true, multiSession: true, activeSessions: sessions.size });
});

app.get('/status', requireBridgeAuth, async (req, res) => {
  const sessionId = sanitizeSessionId(req.query.sessionId);
  const session = getOrCreateSession(sessionId);
  if (!session.sock && !session.starting && session.status === 'disconnected') {
    void startSession(sessionId, { allowRestore: true });
  }
  const hasStoredSession = fs.existsSync(path.join(getSessionDir(sessionId), 'creds.json'));
  res.json({
    sessionId: session.id,
    multiSession: true,
    status: session.status,
    qr: session.status === 'connected' ? null : session.qr,
    pairingCode: session.status === 'connected' ? null : session.pairingCode,
    phone: session.phone,
    hasStoredSession: hasStoredSession || session.status === 'connected',
  });
});

app.post('/pairing-code', requireBridgeAuth, async (req, res) => {
  const sessionId = sanitizeSessionId(req.body?.sessionId);
  const phone = String(req.body?.phone || '').replace(/\D/g, '');
  if (phone.length < 8) {
    return res.status(400).json({ ok: false, error: 'Invalid phone number.' });
  }
  const session = getOrCreateSession(sessionId);
  session.pairingActiveUntil = Date.now() + 90_000;
  session.qr = null;

  if (!session.sock) {
    await startSession(sessionId, { allowRestore: false });
    await new Promise((r) => setTimeout(r, 1500));
  }
  if (!session.sock) {
    return res.status(503).json({ ok: false, error: 'WhatsApp socket failed to start.' });
  }
  if (session.status === 'connected') {
    return res.status(409).json({ ok: false, error: 'Session is already connected.' });
  }
  try {
    const code = await session.sock.requestPairingCode(phone);
    session.pairingCode = code;
    return res.json({ ok: true, sessionId, code });
  } catch (err) {
    session.pairingActiveUntil = 0;
    return res.status(500).json({ ok: false, error: err?.message || 'Failed to request pairing code.' });
  }
});

app.post('/restore', requireBridgeAuth, async (req, res) => {
  const sessionId = sanitizeSessionId(req.body?.sessionId);
  const credsBase64 = String(req.body?.credsBase64 || '').trim();
  if (!credsBase64) {
    return res.status(400).json({ ok: false, error: 'Missing credsBase64.' });
  }
  await destroySession(sessionId, false);
  const dir = getSessionDir(sessionId);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'creds.json'), Buffer.from(credsBase64, 'base64'));
  void startSession(sessionId, { allowRestore: false });
  return res.json({ ok: true, sessionId });
});

app.post('/restart', requireBridgeAuth, async (req, res) => {
  const sessionId = sanitizeSessionId(req.body?.sessionId);
  await destroySession(sessionId, false);
  void startSession(sessionId, { allowRestore: true });
  return res.json({ ok: true, sessionId });
});

app.post('/reset', requireBridgeAuth, async (req, res) => {
  const sessionId = sanitizeSessionId(req.body?.sessionId);
  await destroySession(sessionId, true);
  void startSession(sessionId, { allowRestore: false });
  return res.json({ ok: true, sessionId });
});

app.post('/logout', requireBridgeAuth, async (req, res) => {
  const sessionId = sanitizeSessionId(req.body?.sessionId);
  await destroySession(sessionId, true);
  return res.json({ ok: true, sessionId });
});

app.post('/presence', requireBridgeAuth, async (req, res) => {
  const sessionId = sanitizeSessionId(req.body?.sessionId);
  const to = normalizeTargetJid(req.body?.to);
  const session = getOrCreateSession(sessionId);
  if (!session.sock || session.status !== 'connected' || !to) {
    return res.status(200).json({ ok: false });
  }
  try {
    if (req.body?.markRead && req.body?.messageId) {
      await session.sock.readMessages([
        {
          remoteJid: to,
          id: String(req.body.messageId),
          participant: req.body.participant ? String(req.body.participant) : undefined,
        },
      ]);
    }
    if (req.body?.presence) {
      await session.sock.sendPresenceUpdate(String(req.body.presence), to);
    }
    return res.json({ ok: true });
  } catch {
    return res.json({ ok: false });
  }
});

app.get('/contacts', requireBridgeAuth, async (req, res) => {
  const sessionId = sanitizeSessionId(req.query.sessionId);
  const session = getOrCreateSession(sessionId);
  const contacts = Array.from(session.contacts.values()).filter((c) => !c.isGroup);
  const groups = await getSessionGroups(session);
  res.json({ ok: true, sessionId, contacts, groups });
});

app.get('/groups', requireBridgeAuth, async (req, res) => {
  const sessionId = sanitizeSessionId(req.query.sessionId);
  const session = getOrCreateSession(sessionId);
  const groups = await getSessionGroups(session);
  res.json({ ok: true, sessionId, groups });
});

app.post('/send', requireBridgeAuth, async (req, res) => {
  const sessionId = sanitizeSessionId(req.body?.sessionId);
  const to = normalizeTargetJid(req.body?.to);
  const message = String(req.body?.message || '');
  const attachments = Array.isArray(req.body?.attachments) ? req.body.attachments : [];
  const reactionEmoji = typeof req.body?.reactionEmoji === 'string' ? req.body.reactionEmoji.trim() : '';
  const quotedMessageId = typeof req.body?.quotedMessageId === 'string' ? req.body.quotedMessageId.trim() : '';
  const quotedParticipant = typeof req.body?.quotedParticipant === 'string' ? req.body.quotedParticipant.trim() : undefined;
  const typingIndicator = req.body?.typingIndicator !== false;
  const markRead = req.body?.markRead === true;

  const session = getOrCreateSession(sessionId);
  if (!session.sock || session.status !== 'connected') {
    return res.status(503).json({ ok: false, error: 'WhatsApp session is not connected.' });
  }
  if (!to) {
    return res.status(400).json({ ok: false, error: 'Missing recipient JID.' });
  }

  try {
    if (markRead && quotedMessageId) {
      await session.sock
        .readMessages([{ remoteJid: to, id: quotedMessageId, participant: quotedParticipant }])
        .catch(() => {});
    }

    if (reactionEmoji && quotedMessageId) {
      await session.sock
        .sendMessage(to, {
          react: {
            text: reactionEmoji,
            key: { remoteJid: to, id: quotedMessageId, participant: quotedParticipant },
          },
        })
        .catch(() => {});
    }

    if (typingIndicator && (message || attachments.length > 0)) {
      await session.sock.sendPresenceUpdate('composing', to).catch(() => {});
      await new Promise((r) => setTimeout(r, 600));
    }

    let lastMsgId = null;

    if (attachments.length > 0) {
      for (let i = 0; i < attachments.length; i++) {
        const att = attachments[i];
        const buffer = Buffer.from(String(att.base64Data || ''), 'base64');
        const mime = stripMimeParams(att.mimeType || 'application/octet-stream');
        const fileName = String(att.fileName || 'file');
        const caption = i === 0 && message ? message : undefined;

        // WhatsApp rejects raw SVG as image — always deliver SVG as document
        const sendAsImage = att.kind === 'image' && mime.startsWith('image/') && mime !== 'image/svg+xml';
        const content = sendAsImage
          ? { image: buffer, mimetype: mime, caption }
          : { document: buffer, mimetype: mime, fileName, caption };

        const sent = await session.sock.sendMessage(to, content);
        if (sent?.key?.id) {
          lastMsgId = sent.key.id;
          addSentId(session, sent.key.id);
        }
      }
    } else if (message) {
      const sent = await session.sock.sendMessage(to, { text: message });
      if (sent?.key?.id) {
        lastMsgId = sent.key.id;
        addSentId(session, sent.key.id);
      }
    }

    if (typingIndicator) {
      await session.sock.sendPresenceUpdate('paused', to).catch(() => {});
    }

    return res.json({ ok: true, id: lastMsgId, messageId: lastMsgId });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err?.message || 'Failed to send message.' });
  }
});

// Auto-boot any locally stored sessions on restart
app.listen(PORT, () => {
  console.log(`[Bridge] Listening on port ${PORT} (webhook=${WEBHOOK_URL ? 'configured' : 'missing'})`);
  try {
    const entries = fs.readdirSync(AUTH_ROOT, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.isDirectory()) {
        void startSession(entry.name, { allowRestore: false });
      }
    }
  } catch {}
});
