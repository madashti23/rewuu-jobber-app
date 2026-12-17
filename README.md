# Rewuu Feedback Forms for Jobber

A free Jobber app by [Rewuu](https://rewuu.com). Connect your Jobber account, save your **Rewuu Feedback Forms** link once, and copy a ready-to-send feedback request for any job.

_Status: submitted to the Jobber App Marketplace for review (17 December 2026)._

Rewuu builds AI customer feedback software. [Rewuu Feedback Forms](https://rewuu.com) turns questions into short, natural conversations: customers answer in their own words and Rewuu follows up on what matters to them.

## What it does

- Connects a Jobber account with Jobber's OAuth 2.0 authorization-code flow (PKCE S256) and keeps tokens fresh with refresh-token rotation.
- Lists the newest 10 jobs from the connected Jobber account (`id`, `jobNumber`, `title`) through Jobber's GraphQL API.
- Lets the business save the link to its published Rewuu Feedback Forms form (`https://rewuu.com/f/…`) once per Jobber account.
- Shows a ready-to-send feedback message for each job, for example: `Hi! Thanks for your business. We would love your feedback: https://rewuu.com/f/… (Job #42 — Garden clean-up)`.
- Handles disconnects: the Jobber `APP_DISCONNECT` webhook removes stored tokens, and the in-app Disconnect button calls Jobber's `appDisconnect` mutation.
- The app is free. A free Rewuu account is available at https://rewuu.com/signup.

## Architecture

A single zero-dependency Cloudflare Worker (`src/worker.js`) on the Workers Free plan, with one Workers KV namespace (`TOKENS`) and two secrets.

| Route | Method | Purpose |
| --- | --- | --- |
| `/` | GET | Landing page, Connect with Jobber button |
| `/health` | GET | JSON health check |
| `/oauth/connect` | GET | Creates state + PKCE S256 pair, redirects to `https://api.getjobber.com/api/oauth/authorize` |
| `/oauth/callback` | GET | Validates state, exchanges the code at `https://api.getjobber.com/api/oauth/token`, stores encrypted tokens, starts a session |
| `/app` | GET | Connected view: account, saved form link, jobs and messages |
| `/app/settings` | POST | Saves the Rewuu Feedback Forms link (`https://rewuu.com/f/<code>`) |
| `/app/disconnect` | POST | Calls Jobber's `appDisconnect` mutation, removes local tokens and session |
| `/webhooks/jobber` | POST | Verifies `X-Jobber-Hmac-SHA256` (`base64(HMAC-SHA256(rawBody, client secret))`), handles `APP_DISCONNECT` |

### OAuth and token handling

- Authorization URL: `https://api.getjobber.com/api/oauth/authorize` with `response_type=code`, `client_id`, `redirect_uri`, one-time `state`, `code_challenge` and `code_challenge_method=S256`.
- Token URL: `POST https://api.getjobber.com/api/oauth/token` (form-encoded) — authorization-code exchange includes `code_verifier`; refresh uses `grant_type=refresh_token`.
- Access tokens last 60 minutes. Tokens are refreshed before expiry (60-second window) or after a `401`.
- Refresh-token rotation is ON. Every refresh overwrites both the access token and the newest refresh token in KV before any further API call.
- Tokens are encrypted at rest with AES-GCM (key derived from `TOKEN_ENCRYPTION_KEY`); they are never sent to the browser.
- Callback requests without a single valid `state` that matches the browser cookie and the KV record are rejected. A flow started from the Jobber App Marketplace (which arrives without state) is redirected to `/oauth/connect` so a fresh PKCE-protected flow is used; an unsolicited code is never exchanged.

### Webhook

- Jobber sends `POST /webhooks/jobber` with a base64 `X-Jobber-Hmac-SHA256` header computed over the raw body using the app's Client Secret.
- The Worker verifies the signature in constant time, then handles `APP_DISCONNECT` by marking the account inactive, deleting its tokens and deleting saved preferences. It responds well under one second.

## Configure the Jobber app

In the [Jobber Developer Center](https://developer.getjobber.com/apps) create an app with:

| Setting | Value |
| --- | --- |
| App name | Rewuu Feedback Forms |
| Developer name | Rewuu |
| Scopes | Clients, Jobs (the minimum needed to show jobs; no write scopes are requested) |
| OAuth Callback URL | `https://rewuu-jobber-app.madashti23.workers.dev/oauth/callback` |
| Manage App URL | `https://rewuu.com` |
| Webhooks | `APP_DISCONNECT` → `https://rewuu-jobber-app.madashti23.workers.dev/webhooks/jobber` |
| Refresh token rotation | ON |
| Terms of Service URL | `https://rewuu.com/terms` |
| Privacy Policy URL | `https://rewuu.com/privacy` |

## Deploy

1. Create the KV namespace and copy its id into `wrangler.toml`:
   ```sh
   npx wrangler kv namespace create TOKENS
   ```
2. Put the app's Client ID in `wrangler.toml` under `[vars] JOBBER_CLIENT_ID`.
3. Set the secrets:
   ```sh
   npx wrangler secret put JOBBER_CLIENT_SECRET
   npx wrangler secret put TOKEN_ENCRYPTION_KEY
   ```
   `TOKEN_ENCRYPTION_KEY` can be any long random string (for example `openssl rand -base64 32`).
4. Deploy:
   ```sh
   npx wrangler deploy
   ```
5. Open `https://rewuu-jobber-app.madashti23.workers.dev/`, click **Connect with Jobber**, approve access, save a Rewuu Feedback Forms link, and copy a job message.

## Local development

```sh
npm test           # node --test (unit + route tests)
npm run scan:wording
npm run dev        # npx wrangler dev
```

## Data and privacy

- Stored per Jobber account in Workers KV: Jobber account id and name, encrypted access and refresh tokens, connection timestamps, active flag, and the saved Rewuu Feedback Forms link.
- Job titles and numbers are fetched from Jobber on request and shown only to the connected session; they are not stored.
- No Jobber customer personal data is stored by this app.
- Disconnecting in the app or from Jobber removes the tokens; the account record is marked inactive.

## License

MIT © Rewuu
