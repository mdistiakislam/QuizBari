/* QuizBari Cloudflare Worker (কোনো dependency নেই)
   গোপন তথ্য: env.FIREBASE_SERVICE_ACCOUNT_JSON (Cloudflare Secret হিসেবে রাখতে হবে)
   ঐচ্ছিক: env.ALLOWED_ORIGIN (যেমন https://mdistiakislam.github.io)। না দিলে * চলবে,
           তবে production-এ নিজের সাইটের origin বসানোই ভালো।
           env.ADMIN_UID (শুধু তথ্যের জন্য; Worker admin কাজ করে না)
   সিস্টেম সেটিংস (নিবন্ধন খোলা/বন্ধ, রক্ষণাবেক্ষণ, লিডারবোর্ডের সর্বনিম্ন পরীক্ষা)
   অ্যাডমিন ড্যাশবোর্ড থেকে settings/site-এ বদলানো হয়। Firestore Rules স্থির থাকে,
   এসব বদলাতে rules আবার প্রকাশ করতে হয় না।
   নীতি: ক্লায়েন্টকে বিশ্বাস নয়। স্কোর, PIN, মেয়াদ, টাইমার, সব সিদ্ধান্ত এখানে।
   সঠিক উত্তর (answerKeys) কখনো ক্লায়েন্টে যায় না, শুধু resultMode অনুমতি দিলে। */

const PROJECT = 'quizbari-eea14';
const SUPER_ADMIN_UID = 'JXyRVImWtAS3uDItu3goPPovGID3';
const FS = `https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents`;
const UNAME = /^[a-z0-9_.]{4,20}$/;
const CODE = /^\d{4,6}$/;
const RESERVED = new Set(['admin','barry','quizbarry','quiz.bari','support','root','owner','null','undefined','system','moderator']);
const MAX_BODY = 64 * 1024;
const PBKDF2_ITER = 60000; // index.html-এর hashSecret-এর সঙ্গে মিলতে হবে

/* ---------- ছোট সাহায্যকারী ---------- */
const enc = new TextEncoder();
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const unhex = h => new Uint8Array((h.match(/../g) || []).map(x => parseInt(x, 16)));
const randHex = n => hex(crypto.getRandomValues(new Uint8Array(n)).buffer);
const r1 = n => Math.round(n * 10) / 10;
const isStr = (v, max) => typeof v === 'string' && v.length <= max;
const cleanId = v => (isStr(v, 80) && /^[A-Za-z0-9_.-]+$/.test(v)) ? v : null;

async function sha256Hex(text) {
  return hex(await crypto.subtle.digest('SHA-256', enc.encode(String(text))));
}
/* রিকভারি কোড: saltসহ PBKDF2 hash, plain সংরক্ষণ হয় না। Exam PIN পরীক্ষার পাতায় দেখানো হয়, তাই plain examPin মিললেও চলবে, আগের hash মিললেও চলবে। */
async function hashSecret(secret, saltHex) {
  const key = await crypto.subtle.importKey('raw', enc.encode(String(secret)), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: unhex(saltHex), iterations: PBKDF2_ITER, hash: 'SHA-256' }, key, 256);
  return hex(bits);
}
function timingSafeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

/* ---------- Firestore REST: মান encode/decode ---------- */
function encodeValue(v) {
  if (v === null || v === undefined) return { nullValue: null };
  if (typeof v === 'boolean') return { booleanValue: v };
  if (typeof v === 'number') return Number.isInteger(v) ? { integerValue: String(v) } : { doubleValue: v };
  if (typeof v === 'string') return { stringValue: v };
  if (Array.isArray(v)) return { arrayValue: { values: v.map(encodeValue) } };
  if (typeof v === 'object') {
    const fields = {};
    for (const [k, val] of Object.entries(v)) fields[k] = encodeValue(val);
    return { mapValue: { fields } };
  }
  return { nullValue: null };
}
function decodeValue(v) {
  if (!v || typeof v !== 'object') return null;
  if ('nullValue' in v) return null;
  if ('booleanValue' in v) return v.booleanValue;
  if ('integerValue' in v) return Number(v.integerValue);
  if ('doubleValue' in v) return v.doubleValue;
  if ('stringValue' in v) return v.stringValue;
  if ('timestampValue' in v) return Date.parse(v.timestampValue);
  if ('arrayValue' in v) return (v.arrayValue.values || []).map(decodeValue);
  if ('mapValue' in v) return decodeFields(v.mapValue.fields || {});
  return null;
}
function decodeFields(fields) {
  const out = {};
  for (const [k, v] of Object.entries(fields || {})) out[k] = decodeValue(v);
  return out;
}
const encodeFields = obj => {
  const fields = {};
  for (const [k, v] of Object.entries(obj)) fields[k] = encodeValue(v);
  return fields;
};

/* ---------- Service account দিয়ে Google OAuth token ---------- */
let tokenCache = { token: null, exp: 0 };
const b64url = buf => btoa(String.fromCharCode(...new Uint8Array(buf)))
  .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

async function googleToken(env) {
  if (tokenCache.token && Date.now() < tokenCache.exp - 60000) return tokenCache.token;
  if (!env.FIREBASE_SERVICE_ACCOUNT_JSON) throw new Error('FIREBASE_SERVICE_ACCOUNT_JSON secret নেই');
  const sa = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT_JSON);
  const now = Math.floor(Date.now() / 1000);
  const header = b64url(enc.encode(JSON.stringify({ alg: 'RS256', typ: 'JWT' })));
  const claim = b64url(enc.encode(JSON.stringify({
    iss: sa.client_email,
    scope: 'https://www.googleapis.com/auth/datastore',
    aud: 'https://oauth2.googleapis.com/token',
    iat: now, exp: now + 3600
  })));
  const pem = sa.private_key.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  const der = Uint8Array.from(atob(pem), c => c.charCodeAt(0));
  const key = await crypto.subtle.importKey('pkcs8', der.buffer,
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, enc.encode(`${header}.${claim}`));
  const jwt = `${header}.${claim}.${b64url(sig)}`;
  const res = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion: jwt })
  });
  if (!res.ok) throw new Error('Google token পাওয়া যায়নি: ' + res.status);
  const data = await res.json();
  tokenCache = { token: data.access_token, exp: Date.now() + (data.expires_in || 3600) * 1000 };
  return tokenCache.token;
}

async function fsFetch(env, path, opts = {}) {
  const token = await googleToken(env);
  const res = await fetch(FS + path, {
    ...opts,
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json', ...(opts.headers || {}) }
  });
  return res;
}
async function getDoc(env, path) {
  const res = await fsFetch(env, '/' + path);
  if (res.status === 404) return null;
  if (!res.ok) throw new Error('Firestore read ব্যর্থ: ' + res.status);
  const doc = await res.json();
  return decodeFields(doc.fields);
}
async function setDoc(env, path, data) {
  const res = await fsFetch(env, '/' + path, {
    method: 'PATCH',
    body: JSON.stringify({ fields: encodeFields(data) })
  });
  if (!res.ok) throw new Error('Firestore write ব্যর্থ: ' + res.status + ' ' + (await res.text()).slice(0, 200));
  return true;
}
/* এক field দিয়ে খোঁজা (single-field index Firestore নিজে বানায়) */
async function queryEq(env, collection, field, value, limit = 1000) {
  const res = await fsFetch(env, ':runQuery', {
    method: 'POST',
    body: JSON.stringify({
      structuredQuery: {
        from: [{ collectionId: collection }],
        where: { fieldFilter: { field: { fieldPath: field }, op: 'EQUAL', value: encodeValue(value) } },
        limit
      }
    })
  });
  if (!res.ok) throw new Error('Firestore query ব্যর্থ: ' + res.status);
  const rows = await res.json();
  return rows.filter(r => r.document).map(r => ({
    id: r.document.name.split('/').pop(),
    ...decodeFields(r.document.fields)
  }));
}

/* ---------- Rate limit: ৫ বার ভুল → ১০ মিনিট ব্লক ---------- */
async function rateCheck(env, key) {
  const doc = await getDoc(env, 'rateLimits/' + key);
  if (doc && doc.blockedUntil && doc.blockedUntil > Date.now()) {
    return Math.ceil((doc.blockedUntil - Date.now()) / 60000);
  }
  return 0;
}
async function rateFail(env, key) {
  const doc = (await getDoc(env, 'rateLimits/' + key)) || { fails: 0, blockedUntil: 0 };
  const fails = (doc.fails || 0) + 1;
  if (fails >= 5) {
    await setDoc(env, 'rateLimits/' + key, { fails: 0, blockedUntil: Date.now() + 10 * 60000, updatedAt: Date.now() });
  } else {
    await setDoc(env, 'rateLimits/' + key, { fails, blockedUntil: 0, updatedAt: Date.now() });
  }
}
async function rateClear(env, key) {
  const doc = await getDoc(env, 'rateLimits/' + key);
  if (doc) await setDoc(env, 'rateLimits/' + key, { fails: 0, blockedUntil: 0, updatedAt: Date.now() });
}

/* ---------- ইউজার যাচাই (device token) ---------- */
async function authUser(env, username, deviceToken) {
  if (!UNAME.test(username || '') || !isStr(deviceToken, 200) || !deviceToken) return null;
  const user = await getDoc(env, 'users/' + username);
  if (!user || user.disabled) return null;
  const hash = await sha256Hex(deviceToken);
  const hashes = Array.isArray(user.tokenHashes) ? user.tokenHashes : [];
  if (!hashes.some(h => timingSafeEqual(h, hash))) return null;
  return user;
}
const publicUser = u => ({
  name: u.name, username: u.username,
  totalPoints: r1(u.totalPoints || 0),
  attemptCount: u.attemptCount || 0,
  avgPct: u.attemptCount ? r1((u.sumPct || 0) / u.attemptCount) : 0
});

/* ---------- সিস্টেম সেটিংস (settings/site, ড্যাশবোর্ড থেকে নিয়ন্ত্রিত) ---------- */
const SETTINGS_DEFAULTS = {
  registrationOpen: true, maintenanceMode: false,
  maintenanceMessage: 'সাইটে রক্ষণাবেক্ষণের কাজ চলছে। একটু পরে আবার চেষ্টা করুন।',
  leaderboardMinExams: 3
};
let settingsCache = { value: null, exp: 0 };
function normalizeSettings(raw) {
  const s = { ...SETTINGS_DEFAULTS, ...(raw && typeof raw === 'object' ? raw : {}) };
  s.registrationOpen = s.registrationOpen !== false;
  s.maintenanceMode = s.maintenanceMode === true;
  s.maintenanceMessage = isStr(s.maintenanceMessage, 300) && s.maintenanceMessage.trim()
    ? s.maintenanceMessage.trim() : SETTINGS_DEFAULTS.maintenanceMessage;
  const min = Number(s.leaderboardMinExams);
  s.leaderboardMinExams = Number.isFinite(min)
    ? Math.min(20, Math.max(1, Math.round(min))) : SETTINGS_DEFAULTS.leaderboardMinExams;
  return s;
}
async function getSettings(env) {
  if (settingsCache.value && Date.now() < settingsCache.exp) return settingsCache.value;
  let value;
  try {
    value = normalizeSettings(await getDoc(env, 'settings/site'));
  } catch (_) {
    value = { ...SETTINGS_DEFAULTS };
  }
  settingsCache = { value, exp: Date.now() + 30000 }; // ৩০ সেকেন্ড cache
  return value;
}
const maintenanceFail = (env, req, s) =>
  fail(env, req, 503, 'রক্ষণাবেক্ষণ চলছে। ' + s.maintenanceMessage);

/* ---------- লিডারবোর্ড summary হালনাগাদ ---------- */
async function updateLeaderboard(env, user) {
  const siteSettings = await getSettings(env);
  const doc = (await getDoc(env, 'leaderboardSummary/current')) || { rows: [] };
  let rows = Array.isArray(doc.rows) ? doc.rows : [];
  const row = {
    name: user.name, username: user.username,
    avg: user.attemptCount ? r1((user.sumPct || 0) / user.attemptCount) : 0,
    pts: r1(user.totalPoints || 0),
    n: user.attemptCount || 0,
    eligible: (user.attemptCount || 0) >= siteSettings.leaderboardMinExams
  };
  rows = rows.filter(r => r.username !== user.username);
  rows.push(row);
  rows.sort((a, b) => b.avg - a.avg || b.pts - a.pts || b.n - a.n);
  rows = rows.slice(0, 200);
  await setDoc(env, 'leaderboardSummary/current', { rows, updatedAt: Date.now() });
  return rows;
}

/* ---------- HTTP ---------- */
function corsHeaders(env, request) {
  const allowed = env.ALLOWED_ORIGIN || '*';
  const origin = request.headers.get('origin') || '';
  return {
    'access-control-allow-origin': allowed === '*' ? '*' : (origin === allowed ? allowed : allowed),
    'access-control-allow-methods': 'GET, POST, OPTIONS',
    'access-control-allow-headers': 'content-type, x-username, x-device-token',
    'access-control-max-age': '86400',
    'vary': 'origin'
  };
}
function json(env, request, status, body) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', ...corsHeaders(env, request) }
  });
}
const fail = (env, req, status, error) => json(env, req, status, { ok: false, error });

async function readBody(request) {
  const text = await request.text();
  if (text.length > MAX_BODY) throw new Error('too-large');
  if (!text) return {};
  const data = JSON.parse(text);
  if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error('bad-json');
  return data; // অজানা field উপেক্ষা করা হয়। প্রতিটি endpoint শুধু দরকারি field পড়ে
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders(env, request) });
    }
    try {
      /* ----- ইউজারনেম ফাঁকা আছে কি না ----- */
      if (path === '/api/check-username' && request.method === 'POST') {
        const { username } = await readBody(request);
        const un = String(username || '').trim().toLowerCase();
        if (!UNAME.test(un)) return json(env, request, 200, { ok: true, available: false, reason: 'ইউজারনেমে ইংরেজি ছোট অক্ষর, সংখ্যা, ডট ও আন্ডারস্কোর চলবে (৪ থেকে ২০ অক্ষর)।' });
        if (RESERVED.has(un)) return json(env, request, 200, { ok: true, available: false, reason: 'এই ইউজারনেম ব্যবহার করা যাবে না।' });
        const existing = await getDoc(env, 'users/' + un);
        return json(env, request, 200, { ok: true, available: !existing, reason: existing ? 'এই ইউজারনেম আগেই নেওয়া হয়েছে।' : '' });
      }

      /* ----- নতুন প্রার্থী নিবন্ধন ----- */
      if (path === '/api/register' && request.method === 'POST') {
        const siteSettings = await getSettings(env);
        if (siteSettings.maintenanceMode) return maintenanceFail(env, request, siteSettings);
        if (!siteSettings.registrationOpen) {
          return fail(env, request, 403, 'নতুন অ্যাকাউন্ট তৈরি আপাতত বন্ধ আছে। আগের অ্যাকাউন্ট থাকলে লগইন করুন।');
        }
        const body = await readBody(request);
        const name = isStr(body.name, 60) ? body.name.trim() : '';
        const username = String(body.username || '').trim().toLowerCase();
        const code = String(body.code || '');
        if (name.length < 2) return fail(env, request, 400, 'আপনার নাম লিখুন।');
        if (!UNAME.test(username) || RESERVED.has(username)) return fail(env, request, 400, 'ইউজারনেম ঠিক নেই। ইংরেজি ছোট অক্ষর, সংখ্যা, ডট ও আন্ডারস্কোর (৪ থেকে ২০ অক্ষর)।');
        if (!CODE.test(code)) return fail(env, request, 400, 'রিকভারি কোড ৪ থেকে ৬ সংখ্যার হতে হবে।');
        if (await getDoc(env, 'users/' + username)) return fail(env, request, 409, 'এই ইউজারনেম আগেই নেওয়া হয়েছে। অন্য একটি বেছে নিন।');
        const codeSalt = randHex(16);
        const deviceToken = randHex(32);
        const user = {
          name, username,
          codeSalt, codeHash: await hashSecret(code, codeSalt),
          tokenHashes: [await sha256Hex(deviceToken)],
          totalPoints: 0, sumPct: 0, attemptCount: 0,
          disabled: false, createdAt: Date.now(), updatedAt: Date.now()
        };
        await setDoc(env, 'users/' + username, user);
        return json(env, request, 200, { ok: true, deviceToken, user: publicUser(user) });
      }

      /* ----- পুরাতন প্রার্থীর লগইন: কোড অথবা device token ----- */
      if (path === '/api/login' && request.method === 'POST') {
        const body = await readBody(request);
        const username = String(body.username || '').trim().toLowerCase();
        if (!UNAME.test(username)) return fail(env, request, 400, 'ইউজারনেম ঠিক নেই।');
        if (body.deviceToken) {
          const user = await authUser(env, username, body.deviceToken);
          if (!user) return fail(env, request, 401, 'এই ডিভাইসের লগইন মেয়াদ শেষ। রিকভারি কোড দিয়ে লগইন করুন।');
          return json(env, request, 200, { ok: true, user: publicUser(user) });
        }
        const code = String(body.code || '');
        if (!CODE.test(code)) return fail(env, request, 400, 'রিকভারি কোড ৪ থেকে ৬ সংখ্যার হতে হবে।');
        const blocked = await rateCheck(env, 'login_' + username);
        if (blocked) return fail(env, request, 429, `অনেকবার ভুল হয়েছে। ${blocked} মিনিট পরে আবার চেষ্টা করুন।`);
        const user = await getDoc(env, 'users/' + username);
        const okCode = user && !user.disabled &&
          timingSafeEqual(await hashSecret(code, user.codeSalt || ''), user.codeHash || '');
        if (!okCode) {
          await rateFail(env, 'login_' + username);
          return fail(env, request, 401, 'ইউজারনেম বা রিকভারি কোড মিলছে না।');
        }
        await rateClear(env, 'login_' + username);
        const deviceToken = randHex(32);
        const hashes = [...(Array.isArray(user.tokenHashes) ? user.tokenHashes : []), await sha256Hex(deviceToken)].slice(-5);
        await setDoc(env, 'users/' + username, { ...user, tokenHashes: hashes, updatedAt: Date.now() });
        return json(env, request, 200, { ok: true, deviceToken, user: publicUser(user) });
      }

      /* ----- পরীক্ষা শুরু ----- */
      if (path === '/api/start' && request.method === 'POST') {
        const siteSettings = await getSettings(env);
        if (siteSettings.maintenanceMode) return maintenanceFail(env, request, siteSettings);
        const body = await readBody(request);
        const username = String(body.username || '').trim().toLowerCase();
        const examId = cleanId(body.examId);
        if (!examId) return fail(env, request, 400, 'পরীক্ষা পাওয়া যায়নি।');
        const user = await authUser(env, username, body.deviceToken);
        if (!user) return fail(env, request, 401, 'আগে লগইন করুন।');
        const exam = await getDoc(env, 'exams/' + examId);
        const now = Date.now();
        if (!exam || !exam.published || exam.trashed) return fail(env, request, 404, 'পরীক্ষাটি এখন খোলা নেই।');
        if (exam.scheduledAt && now < exam.scheduledAt) return fail(env, request, 403, 'পরীক্ষাটি এখনো খোলেনি।');
        if (exam.expiresAt && now >= exam.expiresAt) return fail(env, request, 403, 'এই পরীক্ষার মেয়াদ শেষ হয়ে গেছে।');
        if (exam.pinEnabled) {
          const key = `pin_${examId}_${username}`;
          const blocked = await rateCheck(env, key);
          if (blocked) return fail(env, request, 429, `অনেকবার ভুল PIN দেওয়া হয়েছে। ${blocked} মিনিট পরে চেষ্টা করুন।`);
          const pin = String(body.pin || '');
          const keyDoc = await getDoc(env, 'answerKeys/' + examId);
          const okPlain = CODE.test(pin) && CODE.test(String(exam.examPin || '')) &&
            timingSafeEqual(pin, String(exam.examPin));
          const okHash = CODE.test(pin) && keyDoc && keyDoc.pinHash &&
            timingSafeEqual(await hashSecret(pin, keyDoc.pinSalt || ''), keyDoc.pinHash);
          const okPin = okPlain || okHash;
          if (!okPin) {
            await rateFail(env, key);
            return fail(env, request, 401, 'PIN ঠিক হয়নি। পরীক্ষার পাতায় দেওয়া PIN-টি আবার দেখে বসান।');
          }
          await rateClear(env, key);
        }
        const examOwnerUid = exam.ownerUid || SUPER_ADMIN_UID;
        const pointId = `${examId}_${username}`;
        const existing = await getDoc(env, 'attempts/' + pointId);
        let attemptId, practice, startedAt;
        if (existing && existing.status === 'started') {
          // আগের অসমাপ্ত attempt, একই attempt, সার্ভারের শুরুর সময়ই চলবে
          attemptId = pointId; practice = false; startedAt = existing.startedAt;
        } else if (existing && existing.status === 'submitted') {
          practice = true; startedAt = now;
          attemptId = `${examId}_${username}_p${now}`;
          await setDoc(env, 'attempts/' + attemptId, {
            examId, examOwnerUid, username, name: user.name, practice: true, status: 'started',
            startedAt, submittedAt: null
          });
        } else {
          practice = false; startedAt = now; attemptId = pointId;
          await setDoc(env, 'attempts/' + attemptId, {
            examId, examOwnerUid, username, name: user.name, practice: false, status: 'started',
            startedAt, submittedAt: null
          });
        }
        const deadline = exam.minutes ? startedAt + exam.minutes * 60000 : null;
        return json(env, request, 200, { ok: true, attemptId, practice, startedAt, deadline, serverNow: now });
      }

      /* ----- উত্তর জমা ও স্কোর (শুধু সার্ভারে) ----- */
      if (path === '/api/submit' && request.method === 'POST') {
        const siteSettings = await getSettings(env);
        if (siteSettings.maintenanceMode) return maintenanceFail(env, request, siteSettings);
        const body = await readBody(request);
        const username = String(body.username || '').trim().toLowerCase();
        const attemptId = cleanId(body.attemptId);
        if (!attemptId) return fail(env, request, 400, 'পরীক্ষার তথ্য পাওয়া যায়নি। আবার শুরু করুন।');
        const user = await authUser(env, username, body.deviceToken);
        if (!user) return fail(env, request, 401, 'আগে লগইন করুন।');
        const attempt = await getDoc(env, 'attempts/' + attemptId);
        if (!attempt || attempt.username !== username) return fail(env, request, 404, 'পরীক্ষার তথ্য পাওয়া যায়নি। আবার শুরু করুন।');
        if (attempt.status === 'submitted') return fail(env, request, 409, 'এই পরীক্ষা আগেই জমা দেওয়া হয়েছে।');
        const exam = await getDoc(env, 'exams/' + attempt.examId);
        const keyDoc = await getDoc(env, 'answerKeys/' + attempt.examId);
        if (!exam || !keyDoc) return fail(env, request, 404, 'পরীক্ষাটি পাওয়া যায়নি।');
        const now = Date.now();
        /* সময় শেষের পর জমা এলেও সংরক্ষিত উত্তর দিয়েই ফলাফল তৈরি হবে।
           প্রার্থী ফাঁকা পাতা বা এররে আটকে থাকবে না। দেরি হলে চিহ্ন থাকে,
           আর সময়ের হিসাব নির্ধারিত সীমার বেশি ধরা হয় না। */
        const late = !!(exam.minutes && now > attempt.startedAt + exam.minutes * 60000 + 60000);
        const answersIn = (body.answers && typeof body.answers === 'object' && !Array.isArray(body.answers)) ? body.answers : {};
        const questions = Array.isArray(exam.questions) ? exam.questions : [];
        const answers = {};
        const per = {};
        let correct = 0, wrong = 0, blank = 0;
        for (const q of questions) {
          const subject = q.subject || 'সাধারণ';
          if (!per[subject]) per[subject] = { c: 0, t: 0 };
          per[subject].t++;
          const given = answersIn[q.id];
          const idx = Number.isInteger(given) && given >= 0 && given <= 3 ? given : null;
          if (idx === null) { blank++; continue; }
          answers[q.id] = idx;
          if (idx === (keyDoc.answers || {})[q.id]) { correct++; per[subject].c++; }
          else wrong++;
        }
        const correctMark = Number(exam.correctMark) || 1;
        const wrongMark = Number(exam.wrongMark) || 0;
        const blankMark = Number(exam.blankMark) || 0; // ঋণাত্মক মান মানে ফাঁকায় কাটা
        const raw = correct * correctMark - wrong * wrongMark + blank * blankMark;
        const score = Math.max(0, r1(raw));
        const max = r1(questions.length * correctMark);
        const pct = max ? r1(score / max * 100) : 0;
        const result = {
          ...attempt, examOwnerUid: exam.ownerUid || attempt.examOwnerUid || SUPER_ADMIN_UID,
          status: 'submitted', submittedAt: now, late,
          secs: Math.max(0, Math.min(exam.minutes ? exam.minutes * 60 : Infinity,
            Math.round((now - attempt.startedAt) / 1000))),
          answers, correct, wrong, blank, score, max, pct, perSubject: per
        };
        await setDoc(env, 'attempts/' + attemptId, result);
        let updatedUser = user;
        if (!attempt.practice) {
          updatedUser = {
            ...user,
            totalPoints: r1((user.totalPoints || 0) + score),
            sumPct: r1((user.sumPct || 0) + pct),
            attemptCount: (user.attemptCount || 0) + 1,
            updatedAt: now
          };
          await setDoc(env, 'users/' + username, updatedUser);
          await updateLeaderboard(env, updatedUser);
        }
        // এই পরীক্ষায় র‍্যাংক (শুধু পয়েন্টের attempt)
        let rank = null;
        if (!attempt.practice) {
          const all = await queryEq(env, 'attempts', 'examId', attempt.examId, 1000);
          const list = all.filter(a => !a.practice && a.status === 'submitted')
            .sort((a, b) => b.pct - a.pct || a.secs - b.secs);
          const i = list.findIndex(a => a.id === attemptId);
          rank = i >= 0 ? i + 1 : null;
        }
        return json(env, request, 200, {
          ok: true, attemptId, practice: !!attempt.practice,
          score, max, pct, correct, wrong, blank, perSubject: per,
          secs: result.secs, rank, cutPct: exam.cutPct ?? 50,
          user: publicUser(updatedUser)
        });
      }

      /* ----- লিডারবোর্ড ----- */
      if (path === '/api/leaderboard' && request.method === 'GET') {
        const siteSettings = await getSettings(env);
        const doc = await getDoc(env, 'leaderboardSummary/current');
        const rows = ((doc && doc.rows) || []).map(r => ({
          ...r, eligible: (r.n || 0) >= siteSettings.leaderboardMinExams
        }));
        return json(env, request, 200, {
          ok: true, rows, leaderboardMinExams: siteSettings.leaderboardMinExams,
          updatedAt: (doc && doc.updatedAt) || null
        });
      }

      /* ----- একটি পরীক্ষার র‍্যাংকিং ----- */
      if (path === '/api/exam-board' && request.method === 'GET') {
        const examId = cleanId(url.searchParams.get('examId') || '');
        if (!examId) return fail(env, request, 400, 'পরীক্ষা পাওয়া যায়নি।');
        const all = await queryEq(env, 'attempts', 'examId', examId, 1000);
        const rows = all.filter(a => !a.practice && a.status === 'submitted')
          .sort((a, b) => b.pct - a.pct || a.secs - b.secs)
          .slice(0, 100)
          .map(a => ({ name: a.name, username: a.username, score: a.score, max: a.max, pct: a.pct, secs: a.secs }));
        return json(env, request, 200, { ok: true, rows });
      }

      /* ----- নিজের পরীক্ষার ইতিহাস ----- */
      if (path === '/api/my-attempts' && request.method === 'POST') {
        const body = await readBody(request);
        const username = String(body.username || '').trim().toLowerCase();
        const user = await authUser(env, username, body.deviceToken);
        if (!user) return fail(env, request, 401, 'আগে লগইন করুন।');
        const all = await queryEq(env, 'attempts', 'username', username, 200);
        const rows = all.filter(a => a.status === 'submitted')
          .sort((a, b) => b.submittedAt - a.submittedAt)
          .map(a => ({
            attemptId: a.id, examId: a.examId, practice: !!a.practice,
            score: a.score, max: a.max, pct: a.pct, correct: a.correct, wrong: a.wrong, blank: a.blank,
            perSubject: a.perSubject || {}, secs: a.secs, submittedAt: a.submittedAt, answers: a.answers || {}
          }));
        return json(env, request, 200, { ok: true, rows, user: publicUser(user) });
      }

      /* ----- সঠিক উত্তর ও ব্যাখ্যা (শুধু অনুমতি থাকলে) ----- */
      if (path === '/api/exam-result-answers' && request.method === 'GET') {
        const examId = cleanId(url.searchParams.get('examId') || '');
        const attemptId = cleanId(url.searchParams.get('attemptId') || '');
        const username = String(request.headers.get('x-username') || url.searchParams.get('username') || '').trim().toLowerCase();
        const deviceToken = request.headers.get('x-device-token') || url.searchParams.get('deviceToken') || '';
        if (!examId || !attemptId) return fail(env, request, 400, 'তথ্য অসম্পূর্ণ।');
        const user = await authUser(env, username, deviceToken);
        if (!user) return fail(env, request, 401, 'আগে লগইন করুন।');
        const attempt = await getDoc(env, 'attempts/' + attemptId);
        if (!attempt || attempt.username !== username || attempt.examId !== examId || attempt.status !== 'submitted') {
          return fail(env, request, 403, 'আগে পরীক্ষাটি জমা দিন।');
        }
        const exam = await getDoc(env, 'exams/' + examId);
        if (!exam) return fail(env, request, 404, 'পরীক্ষাটি পাওয়া যায়নি।');
        const expired = exam.expiresAt && Date.now() >= exam.expiresAt;
        if (exam.resultMode !== 'instant' && !expired) {
          return fail(env, request, 403, 'সঠিক উত্তর ও ব্যাখ্যা মেয়াদ শেষ হলে দেখা যাবে।');
        }
        const keyDoc = await getDoc(env, 'answerKeys/' + examId);
        return json(env, request, 200, {
          ok: true,
          answers: (keyDoc && keyDoc.answers) || {},
          explanations: (keyDoc && keyDoc.explanations) || {}
        });
      }

      /* ----- দৈনিক ভিজিটর গণনা (ব্যক্তিগত তথ্য নয়) ----- */
      if (path === '/api/visit' && request.method === 'POST') {
        await readBody(request);
        const day = new Intl.DateTimeFormat('en-CA', {
          timeZone: 'Asia/Dhaka', year: 'numeric', month: '2-digit', day: '2-digit'
        }).format(Date.now());
        const doc = await getDoc(env, 'visitorStats/' + day);
        const count = (Number(doc && doc.count) || 0) + 1;
        await setDoc(env, 'visitorStats/' + day, { date: day, count, updatedAt: Date.now() });
        return json(env, request, 200, { ok: true, date: day, count });
      }

      return fail(env, request, 404, 'পাতাটি পাওয়া যায়নি।');
    } catch (err) {
      if (err && err.message === 'too-large') return fail(env, request, 413, 'তথ্য অনেক বড়।');
      if (err && err.message === 'bad-json') return fail(env, request, 400, 'তথ্য ঠিকভাবে আসেনি।');
      console.error(err);
      return fail(env, request, 500, 'সার্ভারে সমস্যা হয়েছে। একটু পরে আবার চেষ্টা করুন।');
    }
  }
};
