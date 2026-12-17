# Jobber App Marketplace listing — Rewuu Feedback Forms

## Listing fields

| Field | Value |
| --- | --- |
| App name | Rewuu Feedback Forms |
| Developer name | Rewuu |
| App description | Rewuu builds AI customer feedback software. Rewuu Feedback Forms turns questions into short, natural conversations: customers answer in their own words and Rewuu follows up on what matters. Connect Jobber, save your Rewuu feedback form link once, and copy a ready-to-send request for any job. Free app; free Rewuu account at https://rewuu.com/signup |
| Manage App URL | https://rewuu.com |
| Terms of Service URL | https://rewuu.com/terms |
| Privacy Policy URL | https://rewuu.com/privacy |
| Support / docs | https://rewuu.com/docs |
| App logo | `assets/icon-512x512.png` — 512×512 PNG, square, 11 KB (Jobber: PNG or SVG, square, 384×384 px minimum, max 1 MB) |
| Gallery | `assets/gallery-1.png` (PNG, under 1 MB) |
| OAuth Callback URL | https://rewuu-jobber-app.madashti23.workers.dev/oauth/callback |
| Webhook | `APP_DISCONNECT` → https://rewuu-jobber-app.madashti23.workers.dev/webhooks/jobber |
| Scopes | Clients, Jobs (read-only use; no write scopes requested) |
| Refresh token rotation | ON |

### Features or benefits (max 5, 125 characters each)

1. Copy a ready-to-send Rewuu feedback message for any Jobber job
2. Save your Rewuu Feedback Forms link once and reuse it for every job
3. Customers answer in their own words in a short, natural conversation
4. Connect with Jobber's secure OAuth 2.0 flow — no passwords shared
5. Free app with a free Rewuu Feedback Forms account at https://rewuu.com/signup

## How the app works

1. The business opens the app and clicks **Connect with Jobber**. Jobber's OAuth 2.0 consent screen asks for Clients and Jobs access.
2. In the app, the business pastes the link to its published Rewuu Feedback Forms form (looks like `https://rewuu.com/f/…`) and saves it.
3. The app shows the newest 10 jobs from Jobber. Opening a job shows a ready-to-send message with the feedback link and the job number and title, plus a **Copy message** button.
4. **Disconnect Jobber** in the app calls Jobber's `appDisconnect` mutation and removes stored tokens. If the business disconnects from Jobber's side, the app's `APP_DISCONNECT` webhook removes the stored tokens and marks the connection inactive.

## Review-team test steps

1. Open https://rewuu-jobber-app.madashti23.workers.dev/ and choose **Connect with Jobber** (or use the Connect button on the listing).
2. Approve access for the test Jobber account. You land on the app page showing the connected Jobber account.
3. Paste a Rewuu Feedback Forms link of the form `https://rewuu.com/f/…` (for example https://rewuu.com/f/k8m2x9p4) and choose **Save link**.
4. Open a job under **Jobs** and choose **Copy message**. The message contains the form link, the job number and the job title.
5. Choose **Disconnect Jobber**. Stored tokens are removed and you return to the landing page with a confirmation. Reconnect works the same way as step 1.

## Notes

- The app requests only Clients and Jobs data and never writes to Jobber.
- No Jobber customer personal data is stored. Tokens and the saved form link live in Workers KV; tokens are encrypted with AES-GCM.
- The app is free; the business needs a free Rewuu account at https://rewuu.com/signup to publish a Rewuu Feedback Forms form.
