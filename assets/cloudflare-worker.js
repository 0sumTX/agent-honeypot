// Optional free-tier Cloudflare Worker: wildcard subdomain honeypot (*.yourdomain.com/*).
// Deploy only if your domain's DNS is on Cloudflare with a proxied wildcard (*) DNS record.
//
// Configure via wrangler.toml [vars] + `wrangler secret put HONEYPOT_SECRET`:
//   APEX_HOST       = "yourdomain.com"
//   BAN_WEBHOOK_URL = "https://yourdomain.com/api/honeypot/ban"
//   HONEYPOT_SECRET = (secret matching your app's HONEYPOT_SECRET env var)

// Add any real subdomains that should redirect to apex (e.g. "app", "docs") —
// or remove them from the Worker route if they serve separate origins.
const REDIRECT_ONLY = new Set(["www"]);

// High-confidence scanner/recon subdomain tokens (never legitimate on a simple apex app).
// Intentionally omits dev-guessable names (dev, test, sandbox, console, portal, login, sso)
// and email-client auto-probes (autodiscover) to avoid false positives.
const BAIT = new Set([
  "admin", "administrator", "adm", "root", "internal", "intranet", "corp", "private",
  "staging", "stage", "stg", "devel", "development", "testing", "qa", "uat",
  "preprod", "backup", "bak", "old", "legacy",
  "db", "database", "mysql", "postgres", "pg", "redis", "mongo", "elastic",
  "kibana", "grafana", "prometheus", "jenkins", "ci", "gitlab", "git", "svn",
  "jira", "confluence", "vpn", "mail", "smtp", "imap", "pop", "webmail", "mx",
  "ftp", "sftp", "ssh", "cpanel", "whm", "plesk", "phpmyadmin",
  "panel", "vault",
  "k8s", "kube", "docker", "registry", "origin", "debug", "secret", "hidden",
  "webdisk",
]);

function isBaitPrefix(prefix) {
  for (const part of prefix.split(/[.\-_]+/)) {
    const clean = part.replace(/\d+$/, "");
    if (clean && BAIT.has(clean)) return true;
  }
  return false;
}

export default {
  async fetch(request, env, ctx) {
    const apex = (env.APEX_HOST || "").toLowerCase();
    const url = new URL(request.url);
    const host = url.hostname.toLowerCase();

    if (!apex || host === apex || !host.endsWith("." + apex)) {
      return new Response("not found\n", { status: 404 });
    }

    const prefix = host.slice(0, -(apex.length + 1));

    // Real/known alias subdomains → 308 redirect to apex (preserves method & body).
    if (REDIRECT_ONLY.has(prefix)) {
      return Response.redirect(`https://${apex}${url.pathname}${url.search}`, 308);
    }

    // Bait subdomain → report caller IP to app's 2-strike ban webhook and return plain 404.
    if (isBaitPrefix(prefix)) {
      const ip = request.headers.get("cf-connecting-ip");
      if (ip && env.BAN_WEBHOOK_URL && env.HONEYPOT_SECRET) {
        ctx.waitUntil(
          fetch(env.BAN_WEBHOOK_URL, {
            method: "POST",
            headers: {
              authorization: `Bearer ${env.HONEYPOT_SECRET}`,
              "content-type": "application/json",
            },
            body: JSON.stringify({ ip, host }),
          }).catch(() => {}),
        );
      }
      return new Response("not found\n", { status: 404 });
    }

    // Unknown non-bait subdomain (e.g. an honest guess like api.yourdomain.com) → redirect home.
    return Response.redirect(`https://${apex}${url.pathname}${url.search}`, 308);
  },
};
