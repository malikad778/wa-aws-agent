const { default: makeWASocket, useMultiFileAuthState, DisconnectReason, fetchLatestBaileysVersion, Browsers, jidNormalizedUser } = require('@whiskeysockets/baileys');
const QRCode = require('qrcode');
const pino = require('pino');
const fs = require('fs');
const { execFile } = require('child_process');

const AUTH_DIR = process.env.WA_AUTH_DIR || './state/wa_auth';
const QR_PNG = process.env.WA_QR_PNG || './state/qr.png';
const SENT_LOG = process.env.WA_SENT_LOG || './state/sent_alerts.json';
const PYTHON_BIN = process.env.PYTHON_BIN || 'python3';
const DELETE_AFTER_MS = Number(process.env.AUTO_DELETE_HOURS || 48) * 3600 * 1000;

let sock = null;
let isReady = false;
let selfJid = null;

function loadSent() {
  try {
    if (fs.existsSync(SENT_LOG)) return JSON.parse(fs.readFileSync(SENT_LOG, 'utf8'));
  } catch (e) {}
  return [];
}

function saveSent(list) {
  fs.mkdirSync(require('path').dirname(SENT_LOG), { recursive: true });
  fs.writeFileSync(SENT_LOG, JSON.stringify(list, null, 2), 'utf8');
}

async function sendTracked(text) {
  if (!isReady || !sock || !selfJid) return;
  const r = await sock.sendMessage(selfJid, { text });
  if (r?.key?.id) {
    const list = loadSent();
    list.push({ key: r.key, ts: Number(r.messageTimestamp || Math.floor(Date.now() / 1000)), deleteAt: Date.now() + DELETE_AFTER_MS });
    saveSent(list);
  }
}

function runAgentCli(args, sender) {
  execFile(PYTHON_BIN, ['-m', 'agent.cli', ...args, '--sender', sender], { timeout: 120000 }, async (err, stdout, stderr) => {
    const out = (stdout || '').trim() || (stderr || '').trim() || (err ? err.message : 'Done.');
    await sendTracked(out.slice(0, 3500));
  });
}

async function startBridge() {
  fs.mkdirSync(AUTH_DIR, { recursive: true });
  const { state, saveCreds } = await useMultiFileAuthState(AUTH_DIR);
  const { version } = await fetchLatestBaileysVersion();

  sock = makeWASocket({ version, auth: state, logger: pino({ level: 'silent' }), browser: Browsers.ubuntu('Chrome') });
  sock.ev.on('creds.update', saveCreds);

  sock.ev.on('messages.upsert', async ({ messages }) => {
    for (const m of messages || []) {
      if (!m.key?.fromMe) continue;
      const jid = jidNormalizedUser(m.key.remoteJid || '');
      if (!selfJid || jid !== selfJid) continue;
      const txt = (m.message?.conversation || m.message?.extendedTextMessage?.text || '').trim();
      if (!txt.startsWith('!')) continue;

      if (m.key?.id) {
        const list = loadSent();
        list.push({ key: m.key, ts: Number(m.messageTimestamp || Math.floor(Date.now() / 1000)), deleteAt: Date.now() + DELETE_AFTER_MS });
        saveSent(list);
      }

      const low = txt.toLowerCase();
      if (low === '!delete' || low === '!clear') {
        const list = loadSent();
        for (const item of list) {
          try {
            await sock.chatModify({ deleteForMe: { deleteMedia: false, key: item.key, timestamp: item.ts || Math.floor(Date.now() / 1000) } }, item.key.remoteJid || selfJid);
          } catch (e) {}
        }
        saveSent([]);
        continue;
      }
      if (low === '!pending') {
        runAgentCli(['--pending'], jid);
      } else if (['!cost', '!sec', '!drift', '!baseline', '!inventory', '!verify-audit'].includes(low)) {
        runAgentCli(['--task', low], jid);
      } else if (low === '!readonly on' || low === '!readonly off') {
        runAgentCli(['--readonly', low.split(' ')[1]], jid);
      } else if (low === '!clearmem') {
        runAgentCli(['--clear-memory'], jid);
      } else if (low.startsWith('!approve ')) {
        runAgentCli(['--approve', txt.slice(9).trim()], jid);
      } else if (low.startsWith('!reject ')) {
        runAgentCli(['--reject', txt.slice(8).trim()], jid);
      } else if (low.startsWith('!ai ')) {
        await sendTracked('AWS Agent started...');
        runAgentCli(['--task', txt.slice(4).trim()], jid);
      }
    }
  });

  sock.ev.on('connection.update', async ({ connection, lastDisconnect, qr }) => {
    if (qr) await QRCode.toFile(QR_PNG, qr, { width: 400, margin: 2 });
    if (connection === 'open') {
      isReady = true;
      selfJid = jidNormalizedUser(sock.user?.lid || sock.user?.id || '');
      console.log('[WA] Connected:', selfJid);
      if (fs.existsSync(QR_PNG)) fs.unlinkSync(QR_PNG);
    } else if (connection === 'close') {
      isReady = false;
      if (lastDisconnect?.error?.output?.statusCode !== DisconnectReason.loggedOut) setTimeout(startBridge, 5000);
    }
  });
}

setInterval(async () => {
  if (!isReady || !sock || !selfJid) return;
  const list = loadSent();
  const now = Date.now();
  const keep = [];
  let changed = false;
  for (const item of list) {
    if (now >= item.deleteAt) {
      try {
        await sock.chatModify({ deleteForMe: { deleteMedia: false, key: item.key, timestamp: item.ts || Math.floor(Date.now() / 1000) } }, item.key.remoteJid || selfJid);
        changed = true;
      } catch (e) { keep.push(item); }
    } else { keep.push(item); }
  }
  if (changed) saveSent(keep);
}, 10 * 60 * 1000);

startBridge();
