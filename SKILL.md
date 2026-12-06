---
name: agent-honeypot
description: >
  Add or upgrade a lightweight, privacy-safe 2-strike anti-fuzzing honeypot
  (app-level scanner classifier + optional free Cloudflare Worker subdomain bait)
  in any web app. USE FOR: stopping vulnerability scanners, /.env or wp-admin
  probing, directory fuzzing, brute-force 404 scans, setting up a web honeypot,
  or auditing/upgrading existing anti-scanner middleware and IP bans.
license: MIT
metadata:
  author: 0sumTX
  version: "1.0.1"
---

# 2-Strike Web Honeypot & Anti-Fuzzing Setup

Install a zero-bloat, privacy-safe 2-strike honeypot in any web app (Next.js, Hono, Express, Fastify, FastAPI, Go, Rails, etc.) without paying for an enterprise WAF or requiring the developer to know networking.

- **Strike 1 (first probe/fuzz):** 24-hour temporary ban (`403` with expiry timestamp + warning). A rapid burst of probes stays Strike 1.
- **Strike 2 (returns after expiry and fuzzes again):** Permanent ban (`403` with an appeal message pointing to the owner's X/social handle or contact URL).
- **Honest mistakes:** A single typo or wrong HTTP method returns a normal `404`, never a ban.
- **Zero PII:** Raw client IPs are never stored—only salted SHA-256 hashes (IPv6 collapsed to `/64`).
- **No self-lockout:** Localhost is never banned, a kill-switch env var exists, and you output an exact 1-line unban command at the end.

---

## Step 0: Detect Mode & Ask Two Plain-English Questions

Inspect the target repository before asking anything:
1. Detect the **web framework & runtime** (Node vs Edge/Workers vs Python/Go), **routing entrypoint**, **hosting platform** (`vercel.json`, `fly.toml`, `render.yaml`, `railway.json`, `wrangler.toml`, `Dockerfile`/nginx), **existing datastore** (Postgres, SQLite/Turso, Redis/Upstash, or none), and **test runner**.
2. Check whether anti-fuzzing middleware, a `bans` table/store, or a Cloudflare honeypot Worker already exists:
   - **Greenfield mode (nothing exists):** Execute Steps 1–6 end-to-end.
   - **Audit / Upgrade mode (honeypot already exists):** Diff the existing implementation against Steps 1–6 and patch only the gaps without breaking existing routes or schema.
3. Ask the developer **at most two short, jargon-free questions** (if they say "just ship it" or "use defaults", proceed immediately with defaults):
   - **Permanent-ban appeal contact:** *"If someone gets permanently banned by mistake, what X handle (e.g. `@yourhandle`) or contact URL should the `403` message tell them to reach out to? (Or say 'none'.)"*
   - **Cloudflare subdomain trap:** *"Is your domain's DNS on Cloudflare? If yes, I can also add a free Cloudflare Worker that traps bots scanning fake subdomains like `admin.` or `staging.`"*

---

## Step 1: Inventory Real Routes & Subdomains (Never Lock Out Real Users)

Before writing any blocking code, map every legitimate surface in the repo:
- App pages, API prefixes, static assets, health checks, webhooks, OAuth callbacks.
- Legitimate subdomains (`www`, `app`, `api`, `docs`, etc.).
- Standard browser/crawler paths to **always ignore** (return normal `404`, never count or ban):
  ```regex
  /^\/(favicon\.ico|robots\.txt|sitemap\.xml|manifest\.json|apple-touch-icon[\w-]*\.png|\.well-known\/.*)$/i
  ```
- **Guardrail:** Check if any legitimate app route overlaps with the scanner signatures in Step 3 (for example, an app that intentionally serves `.zip` downloads or `/debug` in dev) and explicitly exempt it.

---

## Step 2: Safe Client IP Extraction, Salted Hashing & 2-Strike Storage

### 2A. Trusted Client IP Extraction (Prevent Spoofing!)
Never blindly trust the first entry of `x-forwarded-for`—attackers can forge it to bypass bans or frame other users. Match the header to the detected hosting platform:

| Platform / Proxy | Trusted Client IP Header | Notes |
|---|---|---|
| **Cloudflare** (proxied) | `cf-connecting-ip` | Set by Cloudflare edge; client cannot spoof when origin only accepts CF traffic. |
| **Vercel** | `x-vercel-forwarded-for` (fallback `x-real-ip`) | Injected by Vercel edge. |
| **Fly.io** | `fly-client-ip` | Injected by Fly proxy. |
| **Render / Railway / AWS ALB / nginx** | Rightmost untrusted hop of `x-forwarded-for` (or `x-real-ip` if proxy overwrites it) | Never read `xff[0]` unless your reverse proxy strips incoming `X-Forwarded-For`. |
| **Local dev / Unknown** | If missing or loopback (`127.0.0.1`, `::1`), return `null` | **Never ban `null` or loopback IPs.** Skipping IP bans locally prevents dev self-lockout. |

### 2B. Normalize & Hash (Zero Raw IPs Stored)
1. Strip whitespace and port if present.
2. Unwrap IPv4-mapped IPv6 (`::ffff:203.0.113.7` → `203.0.113.7`).
3. Collapse IPv6 to its `/64` prefix (first 4 hextets, e.g. `2001:db8:abcd:12::/64`) so rotating residential IPv6 addresses don't evade bans.
4. Hash with SHA-256: `sha256(IP_HASH_SALT + normalizedIp)` → lowercase hex.
   - **Edge runtime note (Next.js Middleware, Cloudflare Workers):** Use Web Crypto `crypto.subtle.digest("SHA-256", ...)` instead of Node's `node:crypto`.
5. **Fail-safe on missing salt:** If `IP_HASH_SALT` is missing at runtime, log one clear warning and skip IP banning (do **not** crash the app or hash with an empty salt).
6. **Kill-switch & Allowlist:** Support `HONEYPOT_DISABLED=1` (bypasses enforcement immediately) and optional comma-separated `HONEYPOT_ALLOWLIST_IPS` (hashed at startup; never banned or blocked).

### 2C. Pick Storage That Matches What the Project Already Uses
Do **not** force the developer to spin up a new database. Use what they already have:

#### Option 1: Postgres (Neon, Supabase, RDS, self-hosted)
```sql
CREATE TABLE IF NOT EXISTS bans (
  kind       TEXT NOT NULL,
  value      TEXT NOT NULL,
  reason     TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ,
  UNIQUE (kind, value)
);
```
**2-strike escalation invariant (CRITICAL):** A scanner sends 50 requests in 1 second. **A single burst must stay Strike 1 (24h temp ban), never jump straight to permanent.** Only escalate when the IP comes back *after* `expires_at` has passed:
```sql
INSERT INTO bans (kind, value, reason, expires_at)
VALUES ('ip_hash', $1, $2, now() + make_interval(hours => $3))
ON CONFLICT (kind, value) DO UPDATE SET
  reason = excluded.reason,
  expires_at = CASE
    WHEN bans.expires_at IS NULL THEN NULL        -- already permanent: never shorten
    WHEN bans.expires_at <= now() THEN NULL       -- returned after temp ban expired: Strike 2 (permanent)
    ELSE bans.expires_at                          -- still inside Strike 1 window: stay temp ban
  END
RETURNING expires_at;
```

#### Option 2: SQLite / Turso / LibSQL
```sql
CREATE TABLE IF NOT EXISTS bans (
  kind       TEXT NOT NULL,
  value      TEXT NOT NULL,
  reason     TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  expires_at TEXT,
  UNIQUE (kind, value)
);

-- $3 = ISO-8601 expiry timestamp (now + 24h) computed in app code; $4 = current ISO-8601 timestamp
INSERT INTO bans (kind, value, reason, expires_at)
VALUES ('ip_hash', $1, $2, $3)
ON CONFLICT (kind, value) DO UPDATE SET
  reason = excluded.reason,
  expires_at = CASE
    WHEN bans.expires_at IS NULL THEN NULL
    WHEN bans.expires_at <= $4 THEN NULL
    ELSE bans.expires_at
  END
RETURNING expires_at;
```

#### Option 3: Redis / Upstash / KV
- Store two keys per IP hash:
  - `hp:ban:<hash>` → `"perm"` (no TTL) or ISO expiry string (TTL = 24h)
  - `hp:seen:<hash>` → `"1"` (TTL = 90 days)
- On strike:
  1. If `hp:ban:<hash>` already exists → keep it unchanged (burst stays Strike 1; permanent stays permanent).
  2. Else if `hp:seen:<hash>` exists → previous temp ban expired! Set `hp:ban:<hash> = "perm"` with no TTL (Strike 2).
  3. Else → first offense! Set `hp:seen:<hash> = "1"` (90d TTL) and `hp:ban:<hash> = <iso>` (24h TTL) (Strike 1).

#### Option 4: No Database Yet (In-Memory Fallback)
- If the app has no database or KV at all, implement the exact same 2-strike state machine in a bounded in-memory `Map` (cap at 10,000 entries, evict oldest) and **tell the developer plainly** in the final summary: *"Bans work immediately, and will persist across deploys once you connect Postgres/SQLite/Redis."*

### 2D. Fast Middleware & Clear `403` Responses
- Cache active bans in memory (`Map<ipHash, Date | null>`) for 60s so normal requests add zero DB latency. Write newly banned hashes directly into a short local `bannedNow` map so the ban takes effect immediately on the current instance.
- Run the ban check early on dynamic routes (skip static assets if desired) and return `403` JSON:
  - **Strike 1 (Temp ban, `expiresAt !== null`):**
    ```json
    {
      "error": "banned",
      "permanent": false,
      "expires_at": "2026-01-02T12:00:00.000Z",
      "message": "Temporarily banned until 2026-01-02T12:00:00.000Z for probing/fuzzing. Repeat after expiry and the ban becomes permanent."
    }
    ```
  - **Strike 2 (Permanent ban, `expiresAt === null`):**
    ```json
    {
      "error": "banned",
      "permanent": true,
      "message": "Permanently banned for repeated fuzzing. Think this is a mistake? Post and tag @YOUR_HANDLE on X."
    }
    ```
    *(If the developer opted out of an appeal handle, end cleanly at `"Permanently banned for repeated fuzzing."`)*

---

## Step 3: 3-Bucket Probe Classifier (`ban` / `count` / `ignore`)

Wire this into the app's `404` / `notFound` handler (so it only runs when no real route matched):

1. **`ban` (immediate strike):** URL-decode path + query once (falling back to raw if `%` escapes are malformed) and test against high-confidence scanner signatures:
   - **Secrets & dotfiles:** `/\/\.(env|git|svn|hg|aws|ssh|kube|htaccess|htpasswd|ds_store|npmrc|docker|vscode|idea)(\/|$|\.|-)/i`, `/\/id_rsa(\.pub)?($|\/)/i`
   - **Legacy CMS & script probes:** `/\.(php\d?|phtml|asp|aspx|jsp|cgi|pl)(\/|$|\?)/i`, `/\/(wp-(admin|login|content|includes|json|config)|xmlrpc|phpmyadmin|pma|myadmin|adminer|phpinfo)/i`
   - **Framework & infra debug endpoints:** `/\/(cgi-bin|actuator|server-status|solr|jenkins|manager\/html|boaform|hnap1|vendor\/phpunit|_ignition|_profiler|telescope|debug\/(default|pprof))/i`
   - **Backup & dump archives:** `/\.(sql|bak|old|orig|swp|tar|tgz|gz|zip|7z|rar)$/i`
   - **Path traversal & OS files:** `/(\.\.|%2e%2e)(\/|\\|%2f|%5c)/i`, `/\/etc\/(passwd|shadow|hosts)|win\.ini|cmd\.exe|\/bin\/(ba)?sh|\/proc\/self/i`
   - **Injection payloads:** `/\$\{jndi:|union(\s|\+|%20)+select|<script|%3cscript|'\s*or\s*'?1'?\s*=\s*'?1/i`
2. **`ignore`:** Matches the Step 1 browser/crawler noise regex → return normal `404`, never count or ban.
3. **`count`:** Everything else (plausible typos like `/v1/usr` or `/pricing-old`) → return a normal, helpful `404`. Track **distinct** lowercased missing paths per `ipHash` in a bounded sliding window:
   - Threshold: **12 distinct missing paths within 10 minutes** → wordlist scan → trigger `banIp`.
   - Repeating the same 2–3 wrong paths 100 times must **never** trip this threshold.

---

## Step 4: Optional Free Cloudflare Worker Subdomain Trap

Only do this if the developer's DNS is on Cloudflare. Use the ready-to-adapt templates in `assets/cloudflare-worker.js` and `assets/wrangler.toml` if present in this skill repo.

1. **Worker (`*.yourdomain.com/*`, Cloudflare Free tier = 100k req/day):**
   - Real subdomains from Step 1 (plus `www`) → `308` redirect to `https://yourdomain.com/...` (or pass through if they host separate services—check Step 1!).
   - Bait wordlist (split subdomain prefix on `.`, `-`, `_`, strip trailing digits): `admin`, `administrator`, `adm`, `root`, `internal`, `intranet`, `corp`, `private`, `staging`, `stage`, `stg`, `devel`, `development`, `testing`, `qa`, `uat`, `preprod`, `backup`, `bak`, `old`, `legacy`, `db`, `database`, `mysql`, `postgres`, `pg`, `redis`, `mongo`, `elastic`, `kibana`, `grafana`, `prometheus`, `jenkins`, `ci`, `gitlab`, `git`, `svn`, `jira`, `confluence`, `vpn`, `mail`, `smtp`, `imap`, `pop`, `webmail`, `mx`, `ftp`, `sftp`, `ssh`, `cpanel`, `whm`, `plesk`, `phpmyadmin`, `panel`, `vault`, `k8s`, `kube`, `docker`, `registry`, `origin`, `debug`, `secret`, `hidden`, `webdisk`. *(Intentionally omits dev-guessable names like `dev`, `test`, `sandbox`, `console`, `portal`, `login`, `sso` and mail-client probes like `autodiscover` so normal developers and email clients aren't accidentally trapped.)*
   - Bait hit → `ctx.waitUntil(fetch(BAN_WEBHOOK_URL, ...))` with `Authorization: Bearer <HONEYPOT_SECRET>` and `{ ip: cfConnectingIp, host }`, then return plain `404`.
   - Unknown non-bait subdomain → honest typo/guess, `308` redirect to apex (app firewall still checks the path).
2. **App Webhook (`POST /api/honeypot/ban`):**
   - Constant-time compare `Authorization: Bearer <HONEYPOT_SECRET>`.
   - Validate `ip` format (IPv4 or IPv6), reject invalid with `400`.
   - Hash with `hashIp(ip)` and call `banIp(hash, "auto: honeypot " + host)`. Never store raw IP.
3. **Plain-English Cloudflare DNS Prerequisite (MUST tell the developer):**
   A Worker route on `*.yourdomain.com/*` will **not fire** unless Cloudflare has a proxied wildcard DNS record! Give the developer these exact 3 clicks:
   1. In Cloudflare Dashboard → **DNS → Records → Add record**: Type `AAAA`, Name `*`, Target `100::`, **Proxy status = Proxied (orange cloud ON)**. *(Existing specific DNS records like `www`, `api`, or mail records automatically take priority over `*`.)*
   2. Set secrets (`wrangler secret put HONEYPOT_SECRET`) and run `wrangler deploy`.
   3. Verify `curl -i https://admin.yourdomain.com/` returns `404` (test from cellular/VPN, or unban yourself afterward).

---

## Step 5: Mandatory Automated Tests

Write and run tests using the project's existing test runner proving all 8 invariants before finishing:
1. Honest typos (`/api/v1`, `/docs`, `/health`, `/pricing`) classify as `count`, never instant `ban`.
2. Browser/crawler noise (`/favicon.ico`, `/robots.txt`, `/.well-known/*`) classifies as `ignore`.
3. Scanner signatures (`/.env`, `/wp-login.php`, `../etc/passwd`, SQLi, JNDI) classify as `ban`.
4. Repeating 2–3 wrong paths 100× never triggers a scan ban; 12+ distinct missing paths in 10 minutes does, and resets after the window expires.
5. **2-strike escalation:** First `banIp` creates a temp ban (`expiresAt !== null`); a second `banIp` during that active temp ban does **not** escalate; a `banIp` *after* `expiresAt` passes escalates to permanent (`expiresAt === null`); subsequent strikes never shorten a permanent ban.
6. `403` response includes expiry timestamp on Strike 1 and the configured appeal text on Strike 2.
7. Loopback IPs (`127.0.0.1`, `::1`), `HONEYPOT_DISABLED=1`, and `HONEYPOT_ALLOWLIST_IPS` are never banned.
8. If `/api/honeypot/ban` was added: bad/missing secret → `401`, invalid IP → `400`, valid IP → hashed and banned (verify raw IP string never appears in storage).

---

## Step 6: Bootstrapping-Friendly Handoff Summary

When tests pass, update `.env.example` (without touching real `.env` secrets) and give the developer a concise, jargon-free checklist containing:
1. **What's protected & what's ignored** (files changed + test results).
2. **Exact env vars to paste into their hosting dashboard**, with copy-paste generator commands:
   ```sh
   openssl rand -hex 32   # use for IP_HASH_SALT
   openssl rand -hex 32   # use for HONEYPOT_SECRET (if Cloudflare Worker enabled)
   ```
3. **Safe test command** (e.g., hitting `/.env` against a staging URL or from a phone on cellular so they don't ban their office Wi-Fi).
4. **1-line emergency unban command** tailored to their exact datastore (SQL `DELETE FROM bans`, Redis `DEL`, or setting `HONEYPOT_DISABLED=1`) so they never fear locking themselves out.

---

*Built by [@0sumTX](https://x.com/0sumTX).*
