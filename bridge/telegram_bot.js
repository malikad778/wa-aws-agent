const https = require('https');
const { execFile } = require('child_process');

const TOKEN = process.env.TELEGRAM_BOT_TOKEN;
const PYTHON_BIN = process.env.PYTHON_BIN || 'python3';
if (!TOKEN) {
  console.error('TELEGRAM_BOT_TOKEN is required');
  process.exit(1);
}

let offset = 0;

function tgCall(method, body) {
  return new Promise((resolve, reject) => {
    const data = JSON.stringify(body || {});
    const req = https.request(`https://api.telegram.org/bot${TOKEN}/${method}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) }
    }, (res) => {
      let raw = '';
      res.on('data', (c) => raw += c);
      res.on('end', () => { try { resolve(JSON.parse(raw)); } catch (e) { reject(e); } });
    });
    req.on('error', reject);
    req.write(data);
    req.end();
  });
}

function runAgent(args, chatId) {
  execFile(PYTHON_BIN, ['-m', 'agent.cli', ...args, '--sender', String(chatId)], { timeout: 120000 }, async (err, stdout, stderr) => {
    const out = (stdout || '').trim() || (stderr || '').trim() || (err ? err.message : 'Done.');
    await tgCall('sendMessage', { chat_id: chatId, text: out.slice(0, 4000) });
  });
}

async function poll() {
  try {
    const res = await tgCall('getUpdates', { offset, timeout: 25 });
    for (const u of res.result || []) {
      offset = u.update_id + 1;
      const msg = u.message;
      if (!msg?.text) continue;
      const txt = msg.text.trim();
      const low = txt.toLowerCase();
      const chatId = msg.chat.id;
      if (low === '!pending') runAgent(['--pending'], chatId);
      else if (low.startsWith('!approve ')) runAgent(['--approve', txt.slice(9).trim()], chatId);
      else if (low.startsWith('!reject ')) runAgent(['--reject', txt.slice(8).trim()], chatId);
      else if (low.startsWith('!ai ')) {
        await tgCall('sendMessage', { chat_id: chatId, text: 'AWS Agent started...' });
        runAgent(['--task', txt.slice(4).trim()], chatId);
      }
    }
  } catch (e) {
    console.error('[TG] Poll error:', e.message);
  }
  setTimeout(poll, 1000);
}

poll();
