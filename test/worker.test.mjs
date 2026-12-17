import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import worker, {
  pkceChallenge,
  makePkcePair,
  isValidFormUrl,
  buildFeedbackMessage,
  verifyWebhookSignature,
  sealJson,
  openJson,
  htmlEscape,
  buildAuthorizeUrl,
  JOBBER_GRAPHQL_VERSION,
} from '../src/worker.js';

const ENV = {
  JOBBER_CLIENT_ID: 'test-client-id',
  JOBBER_CLIENT_SECRET: 'test-client-secret',
  TOKEN_ENCRYPTION_KEY: 'test-encryption-key',
  APP_BASE_URL: 'https://app.example.test',
  TOKENS: null,
};

class FakeKV {
  constructor() { this.map = new Map(); }
  async get(key) { return this.map.has(key) ? this.map.get(key) : null; }
  async put(key, value) { this.map.set(key, String(value)); }
  async delete(key) { this.map.delete(key); }
  async list({ prefix = '' } = {}) {
    return { keys: [...this.map.keys()].filter((k) => k.startsWith(prefix)).map((name) => ({ name })) };
  }
}

function freshEnv() {
  return { ...ENV, TOKENS: new FakeKV() };
}

test('PKCE challenge matches RFC 7636 example', async () => {
  const challenge = await pkceChallenge('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk');
  assert.equal(challenge, 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');
});

test('makePkcePair returns verifier and S256 challenge', async () => {
  const { verifier, challenge } = await makePkcePair();
  assert.ok(verifier.length >= 43 && verifier.length <= 128);
  assert.match(verifier, /^[A-Za-z0-9_-]+$/);
  assert.match(challenge, /^[A-Za-z0-9_-]+$/);
  assert.equal(challenge, await pkceChallenge(verifier));
});

test('authorize URL carries PKCE S256, state and encoded callback', async () => {
  const url = new URL(await buildAuthorizeUrl(ENV, { state: 'state-123', challenge: 'challenge-abc' }));
  assert.equal(url.origin + url.pathname, 'https://api.getjobber.com/api/oauth/authorize');
  assert.equal(url.searchParams.get('response_type'), 'code');
  assert.equal(url.searchParams.get('client_id'), 'test-client-id');
  assert.equal(url.searchParams.get('redirect_uri'), 'https://app.example.test/oauth/callback');
  assert.equal(url.searchParams.get('state'), 'state-123');
  assert.equal(url.searchParams.get('code_challenge'), 'challenge-abc');
  assert.equal(url.searchParams.get('code_challenge_method'), 'S256');
  assert.equal(JOBBER_GRAPHQL_VERSION, '2025-04-16');
});

test('Rewuu form link validation accepts only https://rewuu.com/f/<code>', () => {
  assert.equal(isValidFormUrl('https://rewuu.com/f/k8m2x9p4'), true);
  assert.equal(isValidFormUrl('https://www.rewuu.com/f/M4o34z9b'), true);
  assert.equal(isValidFormUrl('http://rewuu.com/f/k8m2x9p4'), false);
  assert.equal(isValidFormUrl('https://rewuu.com/'), false);
  assert.equal(isValidFormUrl('https://rewuu.com/f/'), false);
  assert.equal(isValidFormUrl('https://rewuu.com.evil.example/f/abc'), false);
  assert.equal(isValidFormUrl('javascript:alert(1)'), false);
  assert.equal(isValidFormUrl(''), false);
});

test('feedback message includes form link, job number and title', () => {
  const message = buildFeedbackMessage('https://rewuu.com/f/k8m2x9p4', { jobNumber: 42, title: 'Garden clean-up' });
  assert.match(message, /https:\/\/rewuu\.com\/f\/k8m2x9p4/);
  assert.match(message, /Job #42/);
  assert.match(message, /Garden clean-up/);
  assert.equal(message.includes('\n'), false);
});

test('webhook signature verification matches HMAC-SHA256 base64', async () => {
  const raw = JSON.stringify({ data: { webHookEvent: { topic: 'APP_DISCONNECT', accountId: 'MQ==' } } });
  const expected = crypto.createHmac('sha256', 'test-client-secret').update(raw).digest('base64');
  assert.equal(await verifyWebhookSignature(raw, expected, 'test-client-secret'), true);
  assert.equal(await verifyWebhookSignature(raw, expected, 'wrong-secret'), false);
  assert.equal(await verifyWebhookSignature(raw, 'not-base64', 'test-client-secret'), false);
  assert.equal(await verifyWebhookSignature(raw, '', 'test-client-secret'), false);
});

test('tokens seal and open with AES-GCM', async () => {
  const sealed = await sealJson(ENV, { accessToken: 'access', refreshToken: 'refresh', expiresAt: 123 });
  assert.equal(typeof sealed.iv, 'string');
  assert.equal(JSON.stringify(sealed).includes('access'), false);
  const opened = await openJson(ENV, sealed);
  assert.deepEqual(opened, { accessToken: 'access', refreshToken: 'refresh', expiresAt: 123 });
});

test('htmlEscape escapes markup', () => {
  assert.equal(htmlEscape('<script>"x"&\'</script>'), '&lt;script&gt;&quot;x&quot;&amp;&#39;&lt;/script&gt;');
});

test('GET /health returns service info', async () => {
  const res = await worker.fetch(new Request('https://app.example.test/health'), freshEnv());
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.ok, true);
  assert.equal(body.service, 'rewuu-jobber-app');
});

test('GET / renders the landing page with a Connect button', async () => {
  const res = await worker.fetch(new Request('https://app.example.test/'), freshEnv());
  assert.equal(res.status, 200);
  const text = await res.text();
  assert.match(text, /Connect with Jobber/);
  assert.match(text, /https:\/\/rewuu\.com\/signup/);
});

test('GET /app without a session redirects to /oauth/connect', async () => {
  const res = await worker.fetch(new Request('https://app.example.test/app'), freshEnv());
  assert.equal(res.status, 302);
  assert.equal(res.headers.get('location'), '/oauth/connect');
});

test('GET /oauth/connect stores PKCE state and redirects to Jobber', async () => {
  const env = freshEnv();
  const res = await worker.fetch(new Request('https://app.example.test/oauth/connect'), env);
  assert.equal(res.status, 302);
  const location = new URL(res.headers.get('location'));
  assert.equal(location.origin + location.pathname, 'https://api.getjobber.com/api/oauth/authorize');
  assert.equal(location.searchParams.get('response_type'), 'code');
  assert.equal(location.searchParams.get('code_challenge_method'), 'S256');
  const state = location.searchParams.get('state');
  assert.ok(state.length >= 16);
  assert.match(res.headers.get('set-cookie'), /jobber_oauth_state=/);
  const saved = JSON.parse(await env.TOKENS.get('state:' + state));
  assert.ok(saved.verifier.length >= 43);
  assert.equal(await pkceChallenge(saved.verifier), location.searchParams.get('code_challenge'));
});

test('callback without state starts a fresh protected flow (marketplace connect)', async () => {
  const res = await worker.fetch(new Request('https://app.example.test/oauth/callback?code=abc'), freshEnv());
  assert.equal(res.status, 302);
  assert.equal(res.headers.get('location'), '/oauth/connect');
});

test('callback with mismatched state is rejected without calling Jobber', async () => {
  const res = await worker.fetch(new Request('https://app.example.test/oauth/callback?code=abc&state=wrong', {
    headers: { cookie: 'jobber_oauth_state=other' },
  }), freshEnv());
  assert.equal(res.status, 400);
  assert.match(await res.text(), /Connection expired/);
});

test('POST /webhooks/jobber rejects an invalid signature', async () => {
  const res = await worker.fetch(new Request('https://app.example.test/webhooks/jobber', {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-jobber-hmac-sha256': 'bad' },
    body: '{"data":{"webHookEvent":{"topic":"APP_DISCONNECT","accountId":"MQ=="}}}',
  }), freshEnv());
  assert.equal(res.status, 401);
});

test('POST /webhooks/jobber handles APP_DISCONNECT for a stored account', async () => {
  const env = freshEnv();
  await env.TOKENS.put('acct:MQ==', JSON.stringify({ id: 'MQ==', name: 'Test', active: true }));
  await env.TOKENS.put('prefs:MQ==', JSON.stringify({ formUrl: 'https://rewuu.com/f/k8m2x9p4' }));
  const raw = JSON.stringify({ data: { webHookEvent: { topic: 'APP_DISCONNECT', accountId: 'MQ==' } } });
  const signature = crypto.createHmac('sha256', env.JOBBER_CLIENT_SECRET).update(raw).digest('base64');
  const res = await worker.fetch(new Request('https://app.example.test/webhooks/jobber', {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-jobber-hmac-sha256': signature },
    body: raw,
  }), env);
  assert.equal(res.status, 200);
  const record = JSON.parse(await env.TOKENS.get('acct:MQ=='));
  assert.equal(record.active, false);
  assert.equal(record.tokens, null);
  assert.equal(await env.TOKENS.get('prefs:MQ=='), null);
});
