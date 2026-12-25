# TapeScan — Red Packets, hassle-free 🧧

**Live:** https://www.tapescan.online

TapeScan lets anyone send a crypto red packet as easily as sending a message. No wallet connect to create, no gas to claim.

## How it works

1. **Sign in** — Continue with Google or email OTP. No wallet connect.
2. **Create** — choose how many packets, Regular or Password, pick a cover, write a greeting.
3. **Fund** — send any BNB Chain coin, any amount, to the packet address (QR shown). No amount input; TapeScan detects the transfer.
4. **Share** — send the link to friends.
5. **Claim** — friends open the link, paste their own wallet address, and claim free. 0 fee, 0 gas, no sign-in.

Equal split, duplicate-claim protection, 7-day expiry, owner refund after expiry.

## Tech

- `frontend/` — static site (HTML/CSS/JS, no build step), cover artwork in `frontend/assets/`
- `backend/src/worker.js` — Cloudflare Worker API (auth, packet create/verify/claim/refund)
- `backend/schema.sql` — Cloudflare D1 schema
- `backend/test/` — local tests, no Cloudflare account needed

## Run the tests

```bash
node backend/test/rpv3.test.mjs
node backend/test/worker.test.mjs
```

## Deploy your own

1. Create a Cloudflare D1 database and run `backend/schema.sql`.
2. Copy `backend/wrangler.toml.example` to `backend/wrangler.toml` and fill in your D1 database ID.
3. Set Worker secrets (see `.env.example`): `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `RESEND_API_KEY`, `PACKET_MASTER_SECRET`. **Never commit real secret values.**
4. Deploy the Worker, then deploy `frontend/` to Cloudflare Pages and point `frontend/_worker.js` at your Worker URL.

## Security notes

- Share secrets live only in the URL fragment (`#p=...`), never in query strings, logs, or browser storage.
- Packet addresses are derived server-side from `PACKET_MASTER_SECRET`; keep it secret and never rotate it on a live deployment, or packet funds become unrecoverable.
- Claimers never sign anything and never pay gas.

## License

MIT — see `LICENSE`.

Built by [@abtonmoy00](https://x.com/abtonmoy00) for the TapeOut community.
