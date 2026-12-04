# agent-honeypot

A single `SKILL.md` that teaches your coding agent (**Claude Code, Cursor, Codex, Gemini CLI, Copilot**) to wire a lightweight, privacy-safe **2-strike honeypot** into any web app in 5 minutes — or audit and upgrade an existing one.

No enterprise WAF bills. No networking degree required. Extracted from [0tx.io](https://0tx.io), where it runs in production against real vulnerability scanners.

![agent-honeypot 2-strike terminal preview](assets/preview.png)

```text
Incoming request
  ├── Real route                      ──▶ 200 OK (zero DB hits, 60s in-memory cache)
  ├── /favicon.ico, /robots.txt       ──▶ 404 (ignored, never counted)
  ├── Honest typo (/v1/usr)           ──▶ 404 (normal — never bans on a typo)
  ├── Scanner probe (/.env, wp-admin,
  │   ../etc/passwd, SQLi, or 12+
  │   distinct 404s in 10m)
  │   OR bait subdomain (admin., db.) ──▶ Strike 1: 24h temp ban (bursts stay Strike 1)
  │                                       Strike 2 (returns after expiry): permanent ban
  │                                       ──▶ 403 telling them to tag @yourhandle on X
```

## What the banned caller sees

**Strike 1 (first probe — 24h cooldown):**
```json
{
  "error": "banned",
  "permanent": false,
  "expires_at": "2026-12-05T12:00:00.000Z",
  "message": "Temporarily banned until 2026-12-05T12:00:00.000Z for probing/fuzzing. Repeat after expiry and the ban becomes permanent."
}
```

**Strike 2 (came back after expiry and fuzzed again):**
```json
{
  "error": "banned",
  "permanent": true,
  "message": "Permanently banned for repeated fuzzing. Think this is a mistake? Post and tag @yourhandle on X."
}
```

## Why devs use this

- **Zero networking guesswork:** Your agent auto-detects your host (Vercel, Cloudflare, Fly.io, Render, Railway, nginx) and picks the right non-spoofable IP header so attackers can't fake `X-Forwarded-For`.
- **Uses whatever storage you already have:** Postgres, Supabase, Neon, SQLite/Turso, Redis/Upstash — or an in-memory fallback if you don't even have a database yet.
- **Zero PII:** Raw client IPs are never stored — only salted SHA-256 hashes (IPv6 collapsed to `/64`).
- **Won't lock you out:** Skips localhost, includes a `HONEYPOT_DISABLED=1` kill-switch + IP allowlist, and hands you a 1-line unban command when it finishes.
- **Optional free subdomain trap:** Includes a drop-in Cloudflare Worker template (`assets/cloudflare-worker.js`) that catches bots probing `admin.`, `staging.`, `db.`, `jenkins.`, etc. on Cloudflare's free tier (100k req/day) — with the exact DNS step explained in plain English.
- **Greenfield or Audit mode:** Already have rate limiting or a firewall? It inspects what you have and upgrades only the gaps.

## Install & Use

### Option 1: Skills CLI (Claude Code, Cursor, Codex, Gemini CLI, Copilot)
```bash
npx skills add 0sumTX/agent-honeypot
```
Then tell your coding agent inside your project:
```text
Use agent-honeypot to add a 2-strike honeypot to this app. My X handle is @yourhandle.
```

### Option 2: Zero-install (point your agent straight at the repo)
```text
Read https://raw.githubusercontent.com/0sumTX/agent-honeypot/main/SKILL.md and add a 2-strike honeypot to this project. My X handle is @yourhandle.
```

## Repo layout

| File | Purpose |
|---|---|
| `SKILL.md` | Full agent workflow: detection, trusted IP headers, 2-strike storage (Postgres/SQLite/Redis/memory), 3-bucket classifier, Cloudflare setup, 8 mandatory tests, and dev handoff checklist. |
| `assets/cloudflare-worker.js` | Drop-in wildcard subdomain bait Worker (`*.yourdomain.com/*`). |
| `assets/wrangler.toml` | Starter Cloudflare Wrangler config for the Worker. |

## License

MIT — built by [@0sumTX](https://x.com/0sumTX) for [0tx.io](https://0tx.io).
