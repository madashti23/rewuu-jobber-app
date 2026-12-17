/**
 * Rewuu Feedback Forms — Jobber app (Cloudflare Worker, zero dependencies).
 *
 * Routes:
 *   GET  /                    landing / status page
 *   GET  /health              JSON health check
 *   GET  /oauth/connect       starts Jobber OAuth 2.0 (authorization code + PKCE S256)
 *   GET  /oauth/callback      validates state, exchanges the code, stores encrypted tokens
 *   GET  /app                 connected view: account, saved Rewuu form link, jobs
 *   POST /app/settings        saves the Rewuu Feedback Forms link (https://rewuu.com/f/...)
 *   POST /app/disconnect      calls Jobber's appDisconnect mutation and clears stored tokens
 *   POST /webhooks/jobber     Jobber webhook receiver (APP_DISCONNECT), HMAC-SHA256 verified
 *
 * Required secrets (wrangler secret put): JOBBER_CLIENT_SECRET, TOKEN_ENCRYPTION_KEY
 * Required vars: JOBBER_CLIENT_ID, APP_BASE_URL
 * Required KV binding: TOKENS
 */

export const SERVICE_NAME = 'rewuu-jobber-app';
export const SERVICE_VERSION = '1.0.0';

export const JOBBER_AUTHORIZE_URL = 'https://api.getjobber.com/api/oauth/authorize';
export const JOBBER_TOKEN_URL = 'https://api.getjobber.com/api/oauth/token';
export const JOBBER_GRAPHQL_URL = 'https://api.getjobber.com/api/graphql';
export const JOBBER_GRAPHQL_VERSION = '2025-04-16';

export const REWUU_SITE_URL = 'https://rewuu.com';
export const REWUU_SIGNUP_URL = 'https://rewuu.com/signup';
export const REWUU_PRIVACY_URL = 'https://rewuu.com/privacy';
export const REWUU_TERMS_URL = 'https://rewuu.com/terms';
export const REWUU_DOCS_URL = 'https://rewuu.com/docs';
export const GITHUB_REPO_URL = 'https://github.com/madashti23/rewuu-jobber-app';
export const DEFAULT_APP_BASE_URL = 'https://rewuu-jobber-app.madashti23.workers.dev';

const STATE_TTL_SECONDS = 600;
const SESSION_TTL_SECONDS = 7 * 24 * 60 * 60;
const SESSION_COOKIE = 'jobber_session';
const STATE_COOKIE = 'jobber_oauth_state';

const JOBS_QUERY = 'query GetJobs { jobs(first: 10) { nodes { id jobNumber title } pageInfo { hasNextPage endCursor } } }';
const ACCOUNT_QUERY = 'query GetAccount { account { id name } }';
const DISCONNECT_MUTATION = 'mutation Disconnect { appDisconnect { app { name author } userErrors { message } } }';

const enc = new TextEncoder();

// ---------------------------------------------------------------- utilities

export function htmlEscape(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

export function toBase64Url(bytes) {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export async function sha256Base64Url(text) {
  const digest = await crypto.subtle.digest('SHA-256', enc.encode(text));
  return toBase64Url(new Uint8Array(digest));
}

export async function pkceChallenge(verifier) {
  return sha256Base64Url(verifier);
}

export async function makePkcePair() {
  const verifier = toBase64Url(crypto.getRandomValues(new Uint8Array(48)));
  return { verifier, challenge: await pkceChallenge(verifier) };
}

export function randomToken(byteLength = 24) {
  return toBase64Url(crypto.getRandomValues(new Uint8Array(byteLength)));
}

export function appBaseUrl(env) {
  return String(env.APP_BASE_URL || DEFAULT_APP_BASE_URL).replace(/\/+$/, '');
}

export async function buildAuthorizeUrl(env, { state, challenge }) {
  const params = new URLSearchParams({
    response_type: 'code',
    client_id: env.JOBBER_CLIENT_ID || '',
    redirect_uri: appBaseUrl(env) + '/oauth/callback',
    state,
    code_challenge: challenge,
    code_challenge_method: 'S256',
  });
  return JOBBER_AUTHORIZE_URL + '?' + params.toString();
}

export function isValidFormUrl(value) {
  try {
    const url = new URL(String(value || '').trim());
    if (url.protocol !== 'https:') return false;
    const host = url.hostname.toLowerCase();
    if (host !== 'rewuu.com' && host !== 'www.rewuu.com') return false;
    return /^\/f\/[A-Za-z0-9_-]{2,}$/.test(url.pathname);
  } catch {
    return false;
  }
}

export function buildFeedbackMessage(formUrl, job) {
  const title = String(job?.title || '').replace(/\s+/g, ' ').trim();
  const number = String(job?.jobNumber || '').trim();
  const ref = [number ? 'Job #' + number : '', title].filter(Boolean).join(' — ');
  return 'Hi! Thanks for your business. We would love your feedback: ' + formUrl + (ref ? ' (' + ref + ')' : '');
}

export async function verifyWebhookSignature(rawBody, headerValue, clientSecret) {
  if (!rawBody || !headerValue || !clientSecret) return false;
  const key = await crypto.subtle.importKey('raw', enc.encode(clientSecret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const signature = await crypto.subtle.sign('HMAC', key, enc.encode(rawBody));
  let expected = '';
  for (const b of new Uint8Array(signature)) expected += String.fromCharCode(b);
  expected = btoa(expected);
  const actual = String(headerValue).trim();
  if (expected.length !== actual.length) return false;
  let diff = 0;
  for (let i = 0; i < expected.length; i++) diff |= expected.charCodeAt(i) ^ actual.charCodeAt(i);
  return diff === 0;
}

// ---------------------------------------------------------------- crypto at rest

async function encryptionKey(env) {
  const material = env.TOKEN_ENCRYPTION_KEY || env.JOBBER_CLIENT_SECRET || 'rewuu-jobber-app-local-key';
  const digest = await crypto.subtle.digest('SHA-256', enc.encode(material));
  return crypto.subtle.importKey('raw', digest, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

export async function sealJson(env, obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipher = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await encryptionKey(env), enc.encode(JSON.stringify(obj)));
  return { v: 1, iv: toBase64Url(iv), ct: toBase64Url(new Uint8Array(cipher)) };
}

export async function openJson(env, sealed) {
  if (!sealed || sealed.v !== 1) return null;
  const b64 = (s) => Uint8Array.from(atob(String(s).replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((String(s).length + 3) % 4)), (c) => c.charCodeAt(0));
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64(sealed.iv) }, await encryptionKey(env), b64(sealed.ct));
  return JSON.parse(new TextDecoder().decode(plain));
}

// ---------------------------------------------------------------- KV model

const accountKey = (id) => 'acct:' + id;
const prefsKey = (id) => 'prefs:' + id;
const sessionKey = (sid) => 'session:' + sid;
const stateKey = (state) => 'state:' + state;

async function getJson(env, key) {
  const raw = await env.TOKENS.get(key);
  if (!raw) return null;
  try { return JSON.parse(raw); } catch { return null; }
}

async function getAccount(env, accountId) {
  return getJson(env, accountKey(accountId));
}

async function saveAccount(env, accountId, record) {
  await env.TOKENS.put(accountKey(accountId), JSON.stringify(record));
}

async function saveTokens(env, accountId, record, tokens) {
  record.tokens = await sealJson(env, {
    accessToken: tokens.accessToken,
    refreshToken: tokens.refreshToken,
    expiresAt: tokens.expiresAt,
  });
  record.updatedAt = new Date().toISOString();
  await saveAccount(env, accountId, record); // always overwrite BEFORE further API calls
}

function parseCookies(request) {
  const out = {};
  const header = request.headers.get('cookie') || '';
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i === -1) continue;
    out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

function cookie(name, value, maxAge) {
  return name + '=' + encodeURIComponent(value) + '; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=' + maxAge;
}

async function currentSession(request, env) {
  const sid = parseCookies(request)[SESSION_COOKIE];
  if (!sid) return null;
  const sess = await getJson(env, sessionKey(sid));
  if (!sess?.accountId) return null;
  return { sid, accountId: sess.accountId };
}

// ---------------------------------------------------------------- Jobber API

async function jobberTokenRequest(env, params) {
  const body = new URLSearchParams({
    client_id: env.JOBBER_CLIENT_ID || '',
    client_secret: env.JOBBER_CLIENT_SECRET || '',
    ...params,
  });
  const res = await fetch(JOBBER_TOKEN_URL, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
    body,
  });
  let data = null;
  try { data = await res.json(); } catch { data = null; }
  return { ok: res.ok, status: res.status, data };
}

export async function refreshAccountTokens(env, accountId, record) {
  const tokens = await openJson(env, record.tokens);
  if (!tokens?.refreshToken) return null;
  const { ok, data } = await jobberTokenRequest(env, { grant_type: 'refresh_token', refresh_token: tokens.refreshToken });
  if (!ok || !data?.access_token) return null;
  const next = {
    accessToken: data.access_token,
    refreshToken: data.refresh_token || tokens.refreshToken, // rotation: always keep the newest
    expiresAt: Date.now() + (Number(data.expires_in) || 3600) * 1000,
  };
  await saveTokens(env, accountId, record, next);
  return next;
}

async function freshAccessToken(env, accountId, record) {
  let tokens = await openJson(env, record.tokens);
  if (!tokens?.accessToken) return null;
  if (tokens.expiresAt && tokens.expiresAt - Date.now() > 60_000) return tokens.accessToken;
  const refreshed = await refreshAccountTokens(env, accountId, record);
  return refreshed?.accessToken || null;
}

async function jobberGraphql(env, accessToken, query, variables) {
  const res = await fetch(JOBBER_GRAPHQL_URL, {
    method: 'POST',
    headers: {
      authorization: 'Bearer ' + accessToken,
      'x-jobber-graphql-version': JOBBER_GRAPHQL_VERSION,
      'content-type': 'application/json',
      accept: 'application/json',
    },
    body: JSON.stringify({ query, variables: variables || {} }),
  });
  let data = null;
  try { data = await res.json(); } catch { data = null; }
  return { status: res.status, ok: res.ok, data };
}

async function graphqlForAccount(env, accountId, record, query, variables) {
  let token = await freshAccessToken(env, accountId, record);
  if (!token) return { needsReconnect: true };
  let result = await jobberGraphql(env, token, query, variables);
  if (result.status === 401) {
    const tokens = await openJson(env, record.tokens);
    if (tokens?.refreshToken) {
      const { ok, data } = await jobberTokenRequest(env, { grant_type: 'refresh_token', refresh_token: tokens.refreshToken });
      if (ok && data?.access_token) {
        const next = {
          accessToken: data.access_token,
          refreshToken: data.refresh_token || tokens.refreshToken,
          expiresAt: Date.now() + (Number(data.expires_in) || 3600) * 1000,
        };
        await saveTokens(env, accountId, record, next);
        result = await jobberGraphql(env, next.accessToken, query, variables);
      }
    }
  }
  return result;
}

async function findAccountKey(env, webhookAccountId) {
  if (!webhookAccountId) return null;
  const direct = accountKey(webhookAccountId);
  if (await env.TOKENS.get(direct)) return direct;
  try {
    const decoded = atob(webhookAccountId);
    const k = accountKey(decoded);
    if (await env.TOKENS.get(k)) return k;
  } catch { /* not base64 */ }
  const list = await env.TOKENS.list({ prefix: 'acct:' });
  for (const key of list.keys) {
    const rec = await getJson(env, key.name);
    if (!rec) continue;
    if (rec.id === webhookAccountId) return key.name;
    try { if (btoa(rec.id) === webhookAccountId) return key.name; } catch { /* ignore */ }
  }
  return null;
}

// ---------------------------------------------------------------- HTML pages

const BASE_STYLE = `
  :root { color-scheme: light; }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; color: #10233f; background: #f4f7fb; line-height: 1.5; }
  main { max-width: 820px; margin: 0 auto; padding: 40px 20px 64px; }
  header.brand { display: flex; align-items: center; gap: 12px; margin-bottom: 28px; }
  header.brand .mark { width: 36px; height: 36px; border-radius: 9px; background: linear-gradient(135deg, #2563eb, #7c3aed); color: #fff; display: grid; place-items: center; font-weight: 700; font-size: 18px; }
  h1 { font-size: 28px; margin: 0 0 8px; }
  h2 { font-size: 19px; margin: 28px 0 10px; }
  p { margin: 0 0 12px; }
  .card { background: #fff; border: 1px solid #dbe4f0; border-radius: 14px; padding: 22px; margin: 16px 0; box-shadow: 0 1px 2px rgba(16,35,63,.04); }
  .btn { display: inline-block; border: 0; border-radius: 10px; padding: 11px 18px; font-size: 15px; font-weight: 600; cursor: pointer; text-decoration: none; }
  .btn.primary { background: #2563eb; color: #fff; }
  .btn.secondary { background: #eef2f9; color: #10233f; }
  .btn.danger { background: #fee2e2; color: #991b1b; }
  input[type=url], input[type=text] { width: 100%; padding: 10px 12px; border: 1px solid #c7d2e3; border-radius: 9px; font-size: 15px; }
  .row { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }
  .muted { color: #5b6b82; font-size: 14px; }
  .ok { background: #ecfdf5; border: 1px solid #a7f3d0; color: #065f46; border-radius: 10px; padding: 10px 14px; }
  .err { background: #fef2f2; border: 1px solid #fecaca; color: #991b1b; border-radius: 10px; padding: 10px 14px; }
  details { border: 1px solid #dbe4f0; border-radius: 10px; padding: 12px 14px; margin: 10px 0; background: #fbfdff; }
  summary { cursor: pointer; font-weight: 600; }
  textarea { width: 100%; min-height: 84px; margin: 10px 0; padding: 10px; border: 1px solid #c7d2e3; border-radius: 8px; font: inherit; font-size: 14px; }
  footer { margin-top: 36px; color: #5b6b82; font-size: 13px; }
  footer a, main a { color: #1d4ed8; }
  @media (max-width: 520px) { main { padding: 24px 14px 48px; } h1 { font-size: 23px; } }
`;

function page({ title, body, nonce, status = 200 }) {
  const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${htmlEscape(title)}</title>
<style>${BASE_STYLE}</style>
</head>
<body>
<main>
<header class="brand"><div class="mark">R</div><div><strong>Rewuu</strong> <span class="muted">Feedback Forms for Jobber</span></div></header>
${body}
<footer>Rewuu builds AI customer feedback software. <a href="${REWUU_SITE_URL}">rewuu.com</a> · <a href="${REWUU_PRIVACY_URL}">Privacy</a> · <a href="${REWUU_DOCS_URL}">Support</a></footer>
</main>
${nonce ? `<script nonce="${nonce}">
document.addEventListener('click', function (event) {
  var btn = event.target.closest('[data-copy]');
  if (!btn) return;
  var area = btn.parentElement.querySelector('textarea');
  if (!area) return;
  area.select();
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(area.value).then(function () { btn.textContent = 'Copied'; }, function () { document.execCommand('copy'); btn.textContent = 'Copied'; });
  } else { document.execCommand('copy'); btn.textContent = 'Copied'; }
});
</script>` : ''}
</body>
</html>`;
  const headers = {
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
    'x-frame-options': 'DENY',
    'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' https://rewuu.com data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'" + (nonce ? `; script-src 'nonce-${nonce}'` : '; script-src \'none\''),
  };
  return new Response(html, { status, headers });
}

function json(data, status = 200, extraHeaders) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...(extraHeaders || {}) },
  });
}

function redirect(location, cookies) {
  const headers = new Headers({ location, 'cache-control': 'no-store' });
  for (const c of cookies || []) headers.append('set-cookie', c);
  return new Response(null, { status: 302, headers });
}

function errorPage(title, message, status = 400) {
  return page({
    title,
    status,
    body: `<h1>${htmlEscape(title)}</h1><div class="card"><p>${htmlEscape(message)}</p><p><a class="btn primary" href="/oauth/connect">Connect with Jobber</a></p></div>`,
  });
}

// ---------------------------------------------------------------- pages

function landingPage(url) {
  const disconnected = url.searchParams.get('disconnected') === '1';
  return page({
    title: 'Rewuu Feedback Forms for Jobber',
    body: `
<h1>Rewuu Feedback Forms for Jobber</h1>
<p class="muted">Copy a ready-to-send Rewuu feedback request for any job in Jobber.</p>
${disconnected ? '<div class="ok" style="margin-top:16px">Disconnected from Jobber. Stored tokens were removed.</div>' : ''}
<div class="card">
  <h2 style="margin-top:0">How it works</h2>
  <p>1. Connect your Jobber account with Jobber's secure OAuth 2.0 flow.</p>
  <p>2. Save the link to your published Rewuu Feedback Forms form (it looks like <code>https://rewuu.com/f/…</code>).</p>
  <p>3. Open any job and copy a ready-to-send feedback message with that link.</p>
  <p class="muted">Rewuu Feedback Forms turns questions into short, natural conversations: customers answer in their own words and Rewuu follows up on what matters to them. You need a free Rewuu account at <a href="${REWUU_SIGNUP_URL}">rewuu.com/signup</a>.</p>
  <p style="margin-top:16px"><a class="btn primary" href="/oauth/connect">Connect with Jobber</a> <a class="btn secondary" href="${REWUU_SIGNUP_URL}">Create a free Rewuu account</a></p>
</div>
<p class="muted">The app is free. <a href="${REWUU_PRIVACY_URL}">Privacy</a> · <a href="${REWUU_TERMS_URL}">Terms</a> · <a href="${GITHUB_REPO_URL}">Source</a></p>`,
  });
}

function appBody({ account, prefs, jobs, jobsError, saved, error, needsReconnect }) {
  const formUrl = prefs?.formUrl || '';
  let jobsHtml = '';
  if (needsReconnect) {
    jobsHtml = '<div class="err">Your Jobber connection expired. <a href="/oauth/connect">Reconnect with Jobber</a>.</div>';
  } else if (jobsError) {
    jobsHtml = '<div class="err">Could not load jobs from Jobber right now. Please try again shortly.</div>';
  } else if (!jobs.length) {
    jobsHtml = '<p class="muted">No jobs found on this Jobber account yet.</p>';
  } else {
    for (const job of jobs) {
      const message = formUrl ? buildFeedbackMessage(formUrl, job) : '';
      jobsHtml += `<details>
  <summary>Job #${htmlEscape(job.jobNumber)} — ${htmlEscape(job.title || 'Untitled job')}</summary>
  ${formUrl
    ? `<textarea readonly aria-label="Feedback message">${htmlEscape(message)}</textarea><button type="button" class="btn secondary" data-copy>Copy message</button>`
    : '<p class="muted">Save your Rewuu Feedback Forms link above to get a ready-to-send message for this job.</p>'}
</details>`;
    }
  }
  return `
<h1>Rewuu Feedback Forms for Jobber</h1>
<p class="muted">Connected to Jobber as <strong>${htmlEscape(account.name || 'Jobber account')}</strong>.</p>
${saved ? '<div class="ok" style="margin-top:14px">Your Rewuu Feedback Forms link was saved.</div>' : ''}
${error ? `<div class="err" style="margin-top:14px">${htmlEscape(error)}</div>` : ''}
<div class="card">
  <h2 style="margin-top:0">Your Rewuu Feedback Forms link</h2>
  <p class="muted">Open your published form in Rewuu, copy its link (it looks like <code>https://rewuu.com/f/…</code>) and save it here once.</p>
  <form method="post" action="/app/settings">
    <input type="url" name="formUrl" required placeholder="https://rewuu.com/f/yourform" value="${htmlEscape(formUrl)}" aria-label="Rewuu Feedback Forms link">
    <div class="row" style="margin-top:10px">
      <button type="submit" class="btn primary">Save link</button>
      <a class="btn secondary" href="${REWUU_SIGNUP_URL}" target="_blank" rel="noopener">Open Rewuu</a>
    </div>
  </form>
</div>
<div class="card">
  <h2 style="margin-top:0">Jobs</h2>
  <p class="muted">Open a job to copy a feedback message with your form link. The newest 10 jobs are shown.</p>
  ${jobsHtml}
</div>
<div class="card">
  <h2 style="margin-top:0">Connection</h2>
  <p class="muted">Disconnecting removes your stored Jobber tokens from this app and tells Jobber to disconnect the app.</p>
  <form method="post" action="/app/disconnect" onsubmit="return confirm('Disconnect Jobber from Rewuu Feedback Forms?')">
    <button type="submit" class="btn danger">Disconnect Jobber</button>
  </form>
</div>`;
}

// ---------------------------------------------------------------- route handlers

async function handleConnect(env) {
  const state = randomToken(16);
  const { verifier, challenge } = await makePkcePair();
  await env.TOKENS.put(stateKey(state), JSON.stringify({ verifier, createdAt: Date.now() }), { expirationTtl: STATE_TTL_SECONDS });
  const location = await buildAuthorizeUrl(env, { state, challenge });
  return redirect(location, [cookie(STATE_COOKIE, state, STATE_TTL_SECONDS)]);
}

async function handleCallback(request, env) {
  const url = new URL(request.url);
  if (url.searchParams.get('error')) {
    return errorPage('Connection cancelled', 'Jobber access was not granted. You can try again whenever you are ready.');
  }
  const code = url.searchParams.get('code');
  const states = url.searchParams.getAll('state');
  if (!code) return errorPage('Missing authorization code', 'Jobber did not return an authorization code. Please start again.');
  if (states.length === 0) {
    // Flow started from Jobber's App Marketplace includes no state/PKCE.
    // Never exchange an unsolicited code: start a fresh, protected flow instead.
    return redirect('/oauth/connect');
  }
  if (states.length !== 1) return errorPage('Invalid connection request', 'The connection request had an invalid state value. Please start again.');
  const state = states[0];
  const cookieState = parseCookies(request)[STATE_COOKIE];
  if (!cookieState || cookieState !== state) {
    return errorPage('Connection expired', 'Your connection request expired or did not match this browser. Please start again.');
  }
  const saved = await getJson(env, stateKey(state));
  await env.TOKENS.delete(stateKey(state));
  if (!saved?.verifier) return errorPage('Connection expired', 'Your connection request expired. Please start again.');

  const token = await jobberTokenRequest(env, {
    grant_type: 'authorization_code',
    code,
    redirect_uri: appBaseUrl(env) + '/oauth/callback',
    code_verifier: saved.verifier,
  });
  if (!token.ok || !token.data?.access_token) {
    return errorPage('Could not connect to Jobber', 'Jobber did not accept the authorization code. Please try connecting again.', 502);
  }

  const tokens = {
    accessToken: token.data.access_token,
    refreshToken: token.data.refresh_token || '',
    expiresAt: Date.now() + (Number(token.data.expires_in) || 3600) * 1000,
  };

  const accountResult = await jobberGraphql(env, tokens.accessToken, ACCOUNT_QUERY);
  const account = accountResult.data?.data?.account;
  if (!account?.id) {
    return errorPage('Could not load the Jobber account', 'Jobber did not return the connected account. Please try connecting again.', 502);
  }

  const record = {
    id: account.id,
    name: account.name || 'Jobber account',
    connectedAt: new Date().toISOString(),
    active: true,
  };
  await saveTokens(env, account.id, record, tokens);

  const sid = randomToken(24);
  await env.TOKENS.put(sessionKey(sid), JSON.stringify({ accountId: account.id, createdAt: Date.now() }), { expirationTtl: SESSION_TTL_SECONDS });
  return redirect('/app', [cookie(SESSION_COOKIE, sid, SESSION_TTL_SECONDS), cookie(STATE_COOKIE, '', 0)]);
}

async function handleApp(request, env) {
  const url = new URL(request.url);
  const session = await currentSession(request, env);
  if (!session) return redirect('/oauth/connect');
  const account = await getAccount(env, session.accountId);
  if (!account || account.active === false) return redirect('/');
  const prefs = (await getJson(env, prefsKey(session.accountId))) || {};
  let jobs = [];
  let jobsError = false;
  let needsReconnect = false;
  const result = await graphqlForAccount(env, session.accountId, account, JOBS_QUERY);
  if (result.needsReconnect) needsReconnect = true;
  else if (result.ok && result.data?.data?.jobs?.nodes) jobs = result.data.data.jobs.nodes;
  else if (result.status === 401) needsReconnect = true;
  else jobsError = true;
  const nonce = randomToken(16);
  return page({
    title: 'Rewuu Feedback Forms for Jobber',
    nonce,
    body: appBody({
      account,
      prefs,
      jobs,
      jobsError,
      needsReconnect,
      saved: url.searchParams.get('saved') === '1',
      error: url.searchParams.get('error') === 'link' ? 'That does not look like a Rewuu Feedback Forms link. It should start with https://rewuu.com/f/.' : '',
    }),
  });
}

async function handleSaveSettings(request, env) {
  const session = await currentSession(request, env);
  if (!session) return redirect('/oauth/connect');
  const form = await request.formData();
  const formUrl = String(form.get('formUrl') || '').trim();
  if (!isValidFormUrl(formUrl)) return redirect('/app?error=link');
  await env.TOKENS.put(prefsKey(session.accountId), JSON.stringify({ formUrl, updatedAt: new Date().toISOString() }));
  return redirect('/app?saved=1');
}

async function handleDisconnect(request, env) {
  const session = await currentSession(request, env);
  if (!session) return redirect('/');
  const account = await getAccount(env, session.accountId);
  if (account) {
    const result = await graphqlForAccount(env, session.accountId, account, DISCONNECT_MUTATION);
    if (!result.needsReconnect && result.ok) {
      // tokens are invalidated on Jobber's side; local cleanup follows below
    }
    await env.TOKENS.delete(accountKey(session.accountId));
    await env.TOKENS.delete(prefsKey(session.accountId));
  }
  await env.TOKENS.delete(sessionKey(session.sid));
  return redirect('/?disconnected=1', [cookie(SESSION_COOKIE, '', 0)]);
}

async function handleWebhook(request, env) {
  const raw = await request.text();
  const signature = request.headers.get('x-jobber-hmac-sha256') || '';
  if (!(await verifyWebhookSignature(raw, signature, env.JOBBER_CLIENT_SECRET))) {
    return json({ ok: false, error: 'invalid signature' }, 401);
  }
  let event;
  try { event = JSON.parse(raw); } catch { return json({ ok: false, error: 'invalid payload' }, 400); }
  const hook = event?.data?.webHookEvent || {};
  if (hook.topic === 'APP_DISCONNECT' && hook.accountId) {
    const key = await findAccountKey(env, hook.accountId);
    if (key) {
      const record = await getJson(env, key);
      const id = key.slice('acct:'.length);
      if (record) {
        record.active = false;
        record.tokens = null;
        record.disconnectedAt = new Date().toISOString();
        await saveAccount(env, id, record);
      }
      await env.TOKENS.delete(prefsKey(id));
    }
  }
  return json({ ok: true });
}

// ---------------------------------------------------------------- fetch entry

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const method = request.method.toUpperCase();
    try {
      if (method === 'GET' && url.pathname === '/') return landingPage(url);
      if (method === 'GET' && url.pathname === '/health') return json({ ok: true, service: SERVICE_NAME, version: SERVICE_VERSION, time: new Date().toISOString() });
      if (method === 'GET' && url.pathname === '/oauth/connect') return await handleConnect(env);
      if (method === 'GET' && url.pathname === '/oauth/callback') return await handleCallback(request, env);
      if (method === 'GET' && url.pathname === '/app') return await handleApp(request, env);
      if (method === 'POST' && url.pathname === '/app/settings') return await handleSaveSettings(request, env);
      if (method === 'POST' && url.pathname === '/app/disconnect') return await handleDisconnect(request, env);
      if (method === 'POST' && url.pathname === '/webhooks/jobber') return await handleWebhook(request, env);
      return json({ ok: false, error: 'not found' }, 404);
    } catch (err) {
      return json({ ok: false, error: 'server error' }, 500);
    }
  },
};
