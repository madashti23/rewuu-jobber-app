# Changelog

## 1.0.0 — 2026-12-17

- Initial release: Rewuu Feedback Forms for Jobber (Cloudflare Worker, zero dependencies).
- Jobber OAuth 2.0 authorization-code flow with state validation and PKCE S256.
- Refresh-token rotation: the newest refresh token is stored before further API calls.
- Jobber GraphQL API: `account` and newest 10 `jobs` (`id`, `jobNumber`, `title`).
- Save a published Rewuu Feedback Forms link (`https://rewuu.com/f/…`) and copy a ready-to-send feedback message per job.
- `APP_DISCONNECT` webhook with HMAC-SHA256 signature verification; in-app Disconnect calls `appDisconnect`.
- AES-GCM token encryption at rest; unit and route tests; wording scan.
