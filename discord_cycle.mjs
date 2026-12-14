// Polyester — verifikasi DISCORD (W1–W30) di GitHub Actions runner.
// HTTP LEWAT curl, BUKAN Node fetch (Cloudflare membedakan fingerprint TLS).
// Alur Discord (dari social_verification.proto):
//   start (provider "DISCORD", method "CHANNEL") -> challenge_code (15 menit)
//   -> pengguna JOIN discord.gg/polyester lalu POST kode itu di #account-connect
//   -> server mengecek channel -> status VERIFIED (TANPA confirm, TANPA MFA)
//   -> klaim harian. Discord TIDAK BISA di-unlink (unlink hanya terima TELEGRAM)
//   dan 1 akun Discord = 1 akun Polyester PERMANEN — jadi Discord hanya bisa
//   untuk 1 akun saja (bukan siklus seperti Telegram).
// Mode (env MODE): start | finish
//   start:  login (SIWE) -> start Discord -> keluarkan challenge_code + expires_at
//   finish: login (SIWE) -> poll status Discord sampai VERIFIED -> klaim harian
// Wallet (env WALLETS): "1" | "1-10" | "1,3,5" | "all" (default "1").
// Input: wallets-bundle.b64 + env POLYESTER_PASSPHRASE (fallback passphrase.txt bila ada).
// Output: results.json. KEAMANAN: challenge_code BOLEH tampil di results/log
// (itu kode sekali pakai untuk pengguna sendiri, kedaluwarsa 15 menit) — tapi
// JWT, private key, passphrase TIDAK PERNAH ditulis ke log maupun results.json.
import { execFileSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { Wallet, verifyMessage } from 'ethers';

const API = 'https://api.testnet.polyester.com';
const HEADERS = {
  'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  'Accept': 'application/json',
  'Accept-Language': 'en-US,en;q=0.9',
  'Content-Type': 'application/json',
  'Origin': 'https://testnet.polyester.com',
  'Referer': 'https://testnet.polyester.com/',
  'Sec-Fetch-Site': 'same-site',
  'Sec-Fetch-Mode': 'cors',
  'Sec-Fetch-Dest': 'empty',
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let tmpDir = null;
const pick = (obj, ...keys) => { for (const k of keys) { if (obj && obj[k] !== undefined && obj[k] !== null) return obj[k]; } return null; };

function curlJson(method, apiPath, { body = null, token = null, extraHeaders = {} } = {}) {
  const reqFile = path.join(tmpDir, 'req.json');
  const resFile = path.join(tmpDir, 'res.json');
  const args = ['-s', '-o', resFile, '-w', '%{http_code}', '-X', method];
  for (const [k, v] of Object.entries(HEADERS)) args.push('-H', `${k}: ${v}`);
  if (token) args.push('-H', `Authorization: Bearer ${token}`);
  for (const [k, v] of Object.entries(extraHeaders)) args.push('-H', `${k}: ${v}`);
  if (body) {
    fs.writeFileSync(reqFile, JSON.stringify(body));
    args.push('--data-binary', `@${reqFile}`);
  }
  args.push(API + apiPath);
  let code = '0';
  try {
    code = execFileSync('curl', args, { encoding: 'utf8', maxBuffer: 1024 * 1024 }).trim();
  } catch (e) {
    return { status: 0, json: null, text: `curl gagal, exit ${e.status ?? '?'}` };
  }
  let raw = '';
  try { raw = fs.readFileSync(resFile, 'utf8'); } catch { /* kosong */ }
  let json = null;
  try { json = JSON.parse(raw); } catch { /* halaman Cloudflare / non-JSON */ }
  return { status: parseInt(code, 10) || 0, json, text: raw.slice(0, 300) };
}

function decryptPk(encB64, passphrase, index) {
  const encPath = path.join(tmpDir, `w${index}.enc`);
  fs.writeFileSync(encPath, Buffer.from(encB64, 'base64'));
  let out;
  try {
    out = execFileSync('openssl', ['enc', '-d', '-aes-256-cbc', '-pbkdf2', '-pass', `pass:${passphrase}`, '-in', encPath], { encoding: 'utf8', maxBuffer: 1024 * 1024 });
  } catch (e) {
    throw new Error(`dekripsi wallet ${index} gagal (openssl exit ${e.status ?? '?'})`);
  } finally {
    try { fs.unlinkSync(encPath); } catch { /* abaikan */ }
  }
  const m = out.match(/Private key:\s*(0x[0-9a-fA-F]{64})/);
  if (!m) throw new Error('Private key line not found for wallet ' + index);
  return m[1];
}

async function loginWallet(index, encB64, passphrase) {
  const pk = decryptPk(encB64, passphrase, index);
  const wallet = new Wallet(pk);
  const address = wallet.address;
  let ch = null;
  for (const wait of [0, 35000, 70000, 140000]) {
    if (wait) await sleep(wait);
    ch = curlJson('POST', '/v1/auth/wallet-challenge', {
      body: { smart_account_address: address, signer_address: address, uri: 'https://testnet.polyester.com', purpose: 'LOGIN' },
    });
    if (ch.status === 200 && ch.json?.message) break;
    if (ch.status !== 429 && ch.status !== 403) break;
  }
  if (ch.status !== 200 || !ch.json?.message) {
    return { ok: false, address, step: 'challenge', error: `HTTP ${ch.status}` };
  }
  const signature = await wallet.signMessage(ch.json.message);
  if (verifyMessage(ch.json.message, signature).toLowerCase() !== address.toLowerCase()) {
    return { ok: false, address, step: 'sign', error: 'signature verify gagal' };
  }
  const login = curlJson('POST', '/v1/auth/login/wallet', {
    body: { smart_account_address: address, signature, message: ch.json.message },
  });
  const token = login.json?.accessToken ?? login.json?.access_token ?? null;
  if (login.status !== 200 || !token) {
    return { ok: false, address, step: 'login', error: `HTTP ${login.status}` };
  }
  const accountId = login.json?.accountId ?? login.json?.account_id ?? null;
  return { ok: true, address, token, accountId };
}

function normStatus(s) {
  if (typeof s === 'string') return s;
  return { 1: 'PENDING_USER_ACTION', 2: 'QUEUED', 3: 'IN_PROGRESS', 4: 'VERIFIED', 5: 'FAILED', 6: 'EXPIRED', 7: 'CANCELLED', 8: 'AWAITING_CONFIRMATION' }[s] || String(s);
}

// --- Start verifikasi Discord: enum STRING ("DISCORD"/"CHANNEL"), bukan angka.
// Discord tidak menerima handle. Mengembalikan challenge_code untuk diposting
// pengguna di #account-connect server Polyester.
async function doDiscordStart(index, session) {
  const { address, token, accountId } = session;
  const st = curlJson('POST', '/v1/auth/social/verification:start', { token, body: { provider: 'DISCORD', method: 'CHANNEL' } });
  const v = st.json?.verification;
  const code = pick(v, 'challengeCode', 'challenge_code') || pick(st.json, 'challengeCode', 'challenge_code');
  if (st.status !== 200 || !code) {
    return { index, address, ok: false, step: 'discord_start', error: `HTTP ${st.status}: ${(pick(st.json?.error, 'message') || st.json?.message || st.text || '').slice(0, 120)}` };
  }
  return {
    index, address, ok: true, account_id: accountId,
    challenge_code: code, expires_at: pick(v, 'expiresAt', 'expires_at') || pick(st.json, 'expiresAt', 'expires_at'),
    status: normStatus(pick(v, 'status')),
  };
}

// --- Finish Discord: poll sampai VERIFIED (server mengecek post di channel),
// lalu klaim harian. TIDAK ada confirm/step-up/unlink untuk Discord.
async function doDiscordFinish(index, session) {
  const { address, token, accountId } = session;
  let ver = null;
  for (let i = 0; i < 20; i++) {
    const g = curlJson('GET', '/v1/auth/social/verification?provider=DISCORD', { token });
    ver = g.json?.verification || null;
    const st = normStatus(pick(ver, 'status'));
    if (ver && st === 'VERIFIED') break;
    if (ver && (st === 'FAILED' || st === 'EXPIRED' || st === 'CANCELLED')) {
      return { index, address, ok: false, step: 'discord_poll', error: `status verifikasi ${st} — mulai ulang` };
    }
    if (i < 19) await sleep(15000);
  }
  const curStatus = normStatus(pick(ver, 'status'));
  if (!ver || curStatus !== 'VERIFIED') {
    return { index, address, ok: false, step: 'discord_poll', error: `status tidak sampai VERIFIED (terakhir: ${ver ? curStatus : 'tidak ada verifikasi'}) — pastikan kode sudah diposting di #account-connect` };
  }
  const claimStatus = curlJson('GET', '/v1/trading/daily-claim', { token });
  const stClaim = claimStatus.json?.state;
  const already = stClaim === 'CLAIMED' || stClaim === 'CLAIM_CLAIMED' || stClaim === 3 || stClaim === 'PROCESSING' || stClaim === 'CLAIM_PROCESSING' || stClaim === 2;
  let claim = null;
  if (!already) {
    const cl = curlJson('POST', '/v1/trading/daily-claim/claim', { token, body: {} });
    const cid = pick(cl.json, 'claimId', 'claim_id');
    if (cl.status === 200 && cid) {
      claim = { claim_id: cid, state: cl.json.state, rewards: (cl.json.rewards || []).map((r) => ({ asset: pick(r, 'assetCode', 'asset_code'), amount_e18: pick(r, 'amountE18', 'amount_e18') })) };
    } else if (cl.status === 400 || cl.status === 409) {
      claim = { already: true, note: 'klaim sudah ada / ditolak sebagai duplikat', rewards: (claimStatus.json?.rewards || []).map((r) => ({ asset: pick(r, 'assetCode', 'asset_code'), amount_e18: pick(r, 'amountE18', 'amount_e18') })) };
    } else {
      return { index, address, ok: false, step: 'claim', error: `HTTP ${cl.status}: ${(pick(cl.json?.error, 'message') || cl.json?.message || cl.text || '').slice(0, 120)}` };
    }
  } else {
    claim = { already: true, rewards: (claimStatus.json?.rewards || []).map((r) => ({ asset: pick(r, 'assetCode', 'asset_code'), amount_e18: pick(r, 'amountE18', 'amount_e18') })) };
  }
  return { index, address, ok: true, account_id: accountId, verified: true, claim, unlinked: false, unlink_note: 'Discord tidak bisa di-unlink (permanen)' };
}

function parseWallets(spec, all) {
  if (!spec || spec === 'all') return all;
  const out = [];
  for (const part of String(spec).split(',')) {
    const p = part.trim();
    if (p.includes('-')) {
      const [a, b] = p.split('-').map(Number);
      for (let i = a; i <= b; i++) out.push(i);
    } else if (p) out.push(Number(p));
  }
  return out.filter((i) => all.includes(i));
}

async function main() {
  const mode = process.env.MODE || 'start';
  let passphrase = process.env.POLYESTER_PASSPHRASE || process.env.WALLET_PASSPHRASE || null;
  if (!passphrase && fs.existsSync('passphrase.txt')) passphrase = fs.readFileSync('passphrase.txt', 'utf8').trim();
  if (!passphrase) throw new Error('POLYESTER_PASSPHRASE belum di-set');
  const bundleB64 = fs.readFileSync('wallets-bundle.b64', 'utf8').trim();
  const bundle = JSON.parse(Buffer.from(bundleB64, 'base64').toString('utf8'));
  const all = Object.keys(bundle).map(Number).sort((a, b) => a - b);
  const indices = parseWallets(process.env.WALLETS || '1', all);
  console.log(`Mode discord-${mode}, wallet: ${indices.map((i) => 'W' + i).join(',')}`);
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'poly-dc-'));
  const results = {};
  let okCount = 0;
  for (const i of indices) {
    try {
      const lg = await loginWallet(i, bundle[String(i)], passphrase);
      if (!lg.ok) { results[i] = { index: i, address: lg.address, ok: false, step: lg.step, error: lg.error }; console.log(`W${i} login GAGAL (${lg.step}): ${lg.error}`); }
      else {
        const session = { address: lg.address, token: lg.token, accountId: lg.accountId };
        if (mode === 'start') {
          const s = await doDiscordStart(i, session);
          results[i] = s;
          if (s.ok) { okCount++; console.log(`W${i} discord start OK — kode: ${s.challenge_code} (kedaluwarsa ${s.expires_at})`); }
          else console.log(`W${i} discord start GAGAL (${s.step}): ${s.error}`);
        } else if (mode === 'finish') {
          const f = await doDiscordFinish(i, session);
          results[i] = f;
          if (f.ok) { okCount++; console.log(`W${i} discord finish OK — klaim: ${JSON.stringify(f.claim?.rewards || [])}`); }
          else console.log(`W${i} discord finish GAGAL (${f.step}): ${f.error}`);
        } else {
          throw new Error('MODE tidak dikenal: ' + mode);
        }
      }
    } catch (e) {
      results[i] = { index: i, ok: false, step: 'exception', error: e.message };
      console.log(`W${i} GAGAL (exception): ${e.message}`);
    }
    if (i !== indices[indices.length - 1]) await sleep(35000);
  }
  const out = { mode: 'discord-' + mode, ran_at: new Date().toISOString(), ok: okCount, total: indices.length, results };
  fs.writeFileSync('results.json', JSON.stringify(out, null, 2));
  console.log(`SELESAI discord-${mode}: ${okCount}/${indices.length}.`);
  fs.rmSync(tmpDir, { recursive: true, force: true });
}

main().catch((e) => { console.error('ERROR:', e.message); process.exit(1); });
