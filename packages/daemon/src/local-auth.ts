/**
 * Localhost browser session authentication for the daemon (`127.0.0.1` / `localhost`).
 *
 * The daemon binds to loopback only, which keeps remote network peers out but does not stop another OS user on a
 * shared host, a sandboxed local process with loopback access, or a header-forging local client from hitting
 * `http://127.0.0.1:<port>` with a spoofed `Origin` header.
 *
 * Every daemon boot generates an in-memory 256-bit `browserSecret` (never written to disk) tied to a host-only
 * `HttpOnly; SameSite=Strict; Path=/` cookie (`oa-local`). A browser obtains that cookie only through an authenticated
 * bootstrap path:
 *   1. A single-use ticket minted internally when the daemon opens the local browser, or via
 *      `POST /api/open-artifacts.local.ticket` by a process holding the owner token. The ticket is the secret, so it
 *      rides the URL fragment (`<redeem>?next=<path>#ticket=<t>`): a fragment is never sent to the daemon in the
 *      request line, never logged, and never sent as a `Referer`. A tiny auto-submit page on the redeem path reads the
 *      fragment and posts the ticket to `/__open-artifacts/auth`, which consumes it and sets the cookie.
 *   2. A valid embedded-view ticket (`?view=<ticket>`) issued over the authenticated Harness API (e.g. Desktop).
 *   3. A single-use 12-character Crockford Base32 sign-in code (`open-artifacts daemon code`) submitted on the zero-JS
 *      local unlock page (`POST /__open-artifacts/auth`), rate-limited to 5 failed attempts.
 */

import { createHmac, randomBytes, randomInt, timingSafeEqual } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';

export const LOCAL_AUTH_PATH = '/__open-artifacts/auth';
/** Fragment-redeem page: reads `#ticket=...` from the URL and posts it to `LOCAL_AUTH_PATH` (never server-readable). */
export const LOCAL_AUTH_REDEEM_PATH = '/__open-artifacts/auth/redeem';
export const LOCAL_SESSION_COOKIE = 'oa-local';

const TICKET_TTL_MS = 60_000;
const MAX_TICKETS = 64;
const CODE_TTL_MS = 5 * 60_000;
const CODE_TRIES = 5;
const CODE_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const MAX_FORM_BYTES = 4096;

/** Constant-time UTF-8 string equality check. */
export function safeTokenEqual(a: string, b: string): boolean {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length > 0 && x.length === y.length && timingSafeEqual(x, y);
}

/** Extracts a single cookie's value from a `Cookie` header, or `null`. */
export function parseCookie(header: string | undefined, name: string): string | null {
  if (!header) return null;
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq < 0) continue;
    if (part.slice(0, eq).trim() === name) return part.slice(eq + 1).trim();
  }
  return null;
}

/** Allows only relative local paths starting with a single `/` and no CR/LF; defaults to `/`. */
export function safeNextPath(raw: string | null | undefined): string {
  if (typeof raw !== 'string') return '/';
  const trimmed = raw.trim();
  if (!trimmed.startsWith('/') || trimmed.startsWith('//') || /[\r\n\0\\]/.test(trimmed)) return '/';
  return trimmed;
}

function escapeAttr(value: string): string {
  return value.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function signInCode(): string {
  const chars = Array.from({ length: 12 }, () => CODE_ALPHABET[randomInt(CODE_ALPHABET.length)]);
  return [0, 4, 8].map((at) => chars.slice(at, at + 4).join('')).join('-');
}

function codeKey(value: string): string {
  return value.toUpperCase().replace(/[\s-]+/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');
}

function isLoopbackAddress(addr: string | undefined): boolean {
  return !!addr && (addr === '127.0.0.1' || addr === '::1' || addr === '::ffff:127.0.0.1');
}

function readFormBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > MAX_FORM_BYTES) {
        req.destroy();
        reject(new Error('Form body too large'));
      } else {
        chunks.push(chunk);
      }
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

export class LocalAuth {
  private readonly secret: string;
  private readonly frameSecret: Buffer;
  private readonly tickets = new Map<string, { next: string; until: number }>();
  private code: { key: string; until: number; tries: number } | null = null;
  private readonly now: () => number;

  constructor(options: { now?: () => number } = {}) {
    this.secret = randomBytes(32).toString('base64url');
    this.frameSecret = randomBytes(32);
    this.now = options.now ?? Date.now;
  }

  /** Per-boot capability key (16 hex chars) embedded in `<id>--<key>.frame.localhost` or `<label>--<key>.type.localhost`. */
  frameKey(kind: 'frame' | 'type', idOrLabel: string): string {
    return createHmac('sha256', this.frameSecret).update(`${kind}:${idOrLabel}`).digest('hex').slice(0, 16);
  }

  /** Constant-time verification of a per-boot named-origin capability key. */
  verifyFrameKey(kind: 'frame' | 'type', idOrLabel: string, key: string | undefined): boolean {
    if (!key || typeof key !== 'string') return false;
    return safeTokenEqual(key, this.frameKey(kind, idOrLabel));
  }

  /** `Set-Cookie` header value for an authenticated local browser session (host-only, HttpOnly, SameSite=Strict). */
  setCookieHeader(): string {
    return `${LOCAL_SESSION_COOKIE}=${this.secret}; HttpOnly; SameSite=Strict; Path=/`;
  }

  /** `Cookie` request header pair (`oa-local=<secret>`), for tests and trusted local callers. */
  cookiePair(): string {
    return `${LOCAL_SESSION_COOKIE}=${this.secret}`;
  }

  /** True when `req` arrived on loopback carrying this daemon's valid `oa-local` session cookie. */
  hasSession(req: IncomingMessage): boolean {
    if (!isLoopbackAddress(req.socket?.remoteAddress)) return false;
    const cookie = parseCookie(typeof req.headers.cookie === 'string' ? req.headers.cookie : undefined, LOCAL_SESSION_COOKIE);
    return cookie !== null && safeTokenEqual(cookie, this.secret);
  }

  /** Mints a single-use short-lived bootstrap ticket for opening a local browser session at `nextPath`. */
  mintTicket(nextPath = '/'): { ticket: string; path: string; expiresInSeconds: number } {
    this.sweepTickets();
    if (this.tickets.size >= MAX_TICKETS) {
      const oldest = this.tickets.keys().next().value;
      if (oldest !== undefined) this.tickets.delete(oldest);
    }
    const ticket = randomBytes(24).toString('base64url');
    const next = safeNextPath(nextPath);
    this.tickets.set(ticket, { next, until: this.now() + TICKET_TTL_MS });
    // The ticket is the secret, so it rides the URL fragment: a fragment is never sent to the server in the request
    // line, never logged, and never sent as a `Referer`. The non-secret `next` stays in the query so the redeem page
    // can read it. `sendRedeemPage` turns the fragment back into a form POST.
    const query = next !== '/' ? `?next=${encodeURIComponent(next)}` : '';
    return { ticket, path: `${LOCAL_AUTH_REDEEM_PATH}${query}#ticket=${ticket}`, expiresInSeconds: Math.floor(TICKET_TTL_MS / 1000) };
  }

  /** Full bootstrap URL on `origin` for a single-use browser session opening `nextPath`. */
  ticketUrl(origin: string, nextPath = '/'): string {
    return `${origin.replace(/\/$/, '')}${this.mintTicket(nextPath).path}`;
  }

  /** Atomically verifies and consumes a single-use ticket, returning its target local path or `null`. */
  consumeTicket(raw: string | null | undefined): string | null {
    this.sweepTickets();
    if (!raw || typeof raw !== 'string') return null;
    for (const [stored, entry] of this.tickets) {
      if (safeTokenEqual(stored, raw)) {
        this.tickets.delete(stored);
        return entry.until > this.now() ? entry.next : null;
      }
    }
    return null;
  }

  /** Issues a single-use 12-character Crockford Base32 sign-in code (replaces any previous unused code). */
  issueCode(): { code: string; expiresInSeconds: number } {
    const formatted = signInCode();
    this.code = { key: codeKey(formatted), until: this.now() + CODE_TTL_MS, tries: 0 };
    return { code: formatted, expiresInSeconds: Math.floor(CODE_TTL_MS / 1000) };
  }

  /** Verifies and consumes the active sign-in code; cancels it after 5 wrong tries. */
  verifyCode(input: string): boolean {
    const active = this.code;
    if (!active) return false;
    if (active.until <= this.now()) {
      this.code = null;
      return false;
    }
    const candidate = codeKey(input);
    if (candidate.length === 12 && safeTokenEqual(candidate, active.key)) {
      this.code = null;
      return true;
    }
    active.tries += 1;
    if (active.tries >= CODE_TRIES) this.code = null;
    return false;
  }

  /** Zero-JS local unlock page for an unauthenticated browser visiting `/` or `/a/<id>`. */
  sendLoginPage(res: ServerResponse, nextPath: string, chinese: boolean, retry = false): void {
    const next = safeNextPath(nextPath);
    const w = chinese
      ? {
          title: '解锁本地作品库',
          step: '在运行 Open Artifacts 的终端里运行以下命令获取一次性验证码（或直接用 open-artifacts open 打开）：',
          then: '把终端显示的验证码填在下面。每个验证码只能用一次，5 分钟内有效，输错 5 次作废。',
          warning: '验证码无效或已过期，请重新生成后再试。',
          label: '一次性验证码',
          button: '继续',
          foot: '此验证防止本机其他用户或未授权进程访问你的本地作品库和 Agent 会话。',
        }
      : {
          title: 'Unlock your local library',
          step: 'In your terminal, run this command for a one-time sign-in code (or open the page with open-artifacts open):',
          then: 'Enter the code it prints below. Each code works once, for 5 minutes, and expires after 5 wrong tries.',
          warning: 'That code did not work. It may be mistyped, already used, or expired. Generate a new code and try again.',
          label: 'Sign-in code',
          button: 'Unlock',
          foot: 'This protects your local library and agent sessions from other local users or unauthorized processes.',
        };
    res.writeHead(401, {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
      'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
      'X-Content-Type-Options': 'nosniff',
    });
    res.end(`<!doctype html><html lang="${chinese ? 'zh-CN' : 'en'}"><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><meta name=color-scheme content="light dark"><title>${w.title} · Open Artifacts</title>
<style>
:root{color-scheme:light dark;--bg:#f2f2f0;--card:#fff;--fg:#1c1c1a;--muted:#5c5c57;--line:rgb(0 0 0/.1);--strong:rgb(0 0 0/.2);--hover:rgb(0 0 0/.05);--accent:#2563eb;--on-accent:#fff;--danger:#c2410c}
@media (prefers-color-scheme:dark){:root{--bg:#1a1a19;--card:#242423;--fg:#ededeb;--muted:#a8a8a3;--line:rgb(255 255 255/.1);--strong:rgb(255 255 255/.2);--hover:rgb(255 255 255/.07);--accent:#60a5fa;--on-accent:#0b1220;--danger:#fb923c}}
*{box-sizing:border-box}
body{margin:0;display:grid;min-height:100vh;place-items:center;padding:24px 16px;background:var(--bg);color:var(--fg);font:14px/20px Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;-webkit-font-smoothing:antialiased}
main{width:min(400px,100%);padding:28px 24px 24px;border:.5px solid var(--line);border-radius:12px;background:var(--card)}
.brand{margin:0;color:var(--muted);font-size:13px;font-weight:500}
h1{margin:6px 0 16px;font-size:20px;font-weight:600;line-height:28px}
p{margin:0 0 8px;color:var(--muted);font-size:13px}
code{display:block;margin:0 0 12px;padding:6px 10px;border-radius:8px;background:var(--hover);color:var(--fg);font:12px/18px ui-monospace,SFMono-Regular,Menlo,monospace;overflow-wrap:anywhere;user-select:all}
form{margin:20px 0 0}
label{display:block;margin:0 0 6px;font-size:13px;font-weight:500}
input{display:block;width:100%;height:40px;margin:0 0 12px;padding:0 12px;border:.5px solid var(--strong);border-radius:8px;background:var(--card);color:var(--fg);font:500 16px/20px ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.08em;text-transform:uppercase;outline:none}
input::placeholder{color:var(--muted);opacity:.6;letter-spacing:.08em}
input:focus{border-color:var(--accent);box-shadow:0 0 0 .5px var(--accent)}
input[aria-invalid=true]{border-color:var(--danger);box-shadow:0 0 0 .5px var(--danger)}
button{display:block;width:100%;height:36px;border:0;border-radius:8px;background:var(--accent);color:var(--on-accent);font:inherit;font-weight:500;cursor:pointer}
button:hover{filter:brightness(1.08)}
button:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
[role=alert]{margin:-4px 0 12px;color:var(--danger)}
.foot{margin:16px 0 0;font-size:12px;line-height:18px}
</style>
<main><p class=brand>Open Artifacts</p><h1>${w.title}</h1><p>${w.step}</p><code>open-artifacts daemon code</code><p>${w.then}</p>
<form method=post action="${LOCAL_AUTH_PATH}"><input type=hidden name=next value="${escapeAttr(next)}"><label for=code>${w.label}</label><input id=code type=text name=code autocomplete=one-time-code autocapitalize=characters autocorrect=off spellcheck=false placeholder=XXXX-XXXX-XXXX required autofocus maxlength=64${retry ? ' aria-invalid=true aria-describedby=problem' : ''}>
${retry ? '<p role=alert id=problem>' + w.warning + '</p>' : ''}<button>${w.button}</button></form><p class=foot>${w.foot}</p></main></html>`);
  }

  /** Handles `GET` (single-use ticket redemption) and `POST` (one-time code form) on `/__open-artifacts/auth`. */
  async handleAuth(req: IncomingMessage, res: ServerResponse, url: URL, ownOrigin: (origin: string) => boolean, chinese: boolean): Promise<void> {
    if (!isLoopbackAddress(req.socket?.remoteAddress)) {
      req.resume();
      res.writeHead(403, { 'Cache-Control': 'no-store', 'Content-Type': 'text/plain; charset=utf-8' }).end('Forbidden');
      return;
    }
    if (req.method === 'GET') {
      req.resume();
      // A ticket is no longer redeemable from the query string: it rides the `#ticket=` fragment of the redeem page,
      // which posts it back (see `handleRedeem`). A direct GET here is the zero-JS unlock page for the sign-in code.
      this.sendLoginPage(res, url.searchParams.get('next') ?? '/', chinese, false);
      return;
    }
    if (req.method === 'POST') {
      const origin = req.headers.origin;
      const site = req.headers['sec-fetch-site'];
      const originValid = origin !== undefined && ownOrigin(origin);
      const siteValid = site === 'same-origin';
      if ((origin !== undefined && !originValid) || (site !== undefined && !siteValid) || (!originValid && !siteValid)) {
        req.resume();
        res.writeHead(403, { 'Cache-Control': 'no-store', 'Content-Type': 'text/plain; charset=utf-8' }).end('Forbidden');
        return;
      }
      let body = '';
      try {
        body = await readFormBody(req);
      } catch {
        res.writeHead(413, { 'Cache-Control': 'no-store', 'Content-Type': 'text/plain; charset=utf-8' }).end('Request too large');
        return;
      }
      const form = new URLSearchParams(body);
      const ticket = form.get('ticket');
      if (ticket !== null) {
        // Single-use ticket posted by the fragment redeem page: consume it, then set the cookie. The stored target is
        // the authoritative fallback; a `next` supplied in the form is sanitized exactly like the sign-in code's.
        const target = this.consumeTicket(ticket);
        if (!target) {
          this.sendLoginPage(res, safeNextPath(form.get('next')), chinese, true);
          return;
        }
        const redirectTo = form.get('next') ? safeNextPath(form.get('next')) : target;
        res.writeHead(303, {
          Location: redirectTo,
          'Set-Cookie': this.setCookieHeader(),
          'Cache-Control': 'no-store',
          'Referrer-Policy': 'no-referrer',
        }).end();
        return;
      }
      const next = safeNextPath(form.get('next'));
      if (!this.verifyCode(form.get('code') ?? '')) {
        this.sendLoginPage(res, next, chinese, true);
        return;
      }
      res.writeHead(303, {
        Location: next,
        'Set-Cookie': this.setCookieHeader(),
        'Cache-Control': 'no-store',
      }).end();
      return;
    }
    req.resume();
    res.writeHead(405, { Allow: 'GET, POST', 'Cache-Control': 'no-store' }).end();
  }

  /**
   * Zero-dynamic-content auto-submit page that reads the `#ticket=` fragment and posts it to `LOCAL_AUTH_PATH`.
   *
   * This page renders nothing from the request into its HTML: `ticket` and `next` are read at runtime from the URL and
   * assigned to hidden input `.value` properties (never `innerHTML`), so there is no injection surface. The only script
   * is the static auto-submit below, which is why `script-src 'unsafe-inline'` is scoped to this page alone — the
   * sign-in/code unlock page keeps `default-src 'none'` (zero-JS).
   */
  sendRedeemPage(res: ServerResponse, chinese: boolean): void {
    const w = chinese
      ? { signingIn: '正在登录…', noScript: '需要启用 JavaScript 才能打开此页面。' }
      : { signingIn: 'Signing in…', noScript: 'JavaScript is required to open this page.' };
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
      'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
    });
    res.end(`<!doctype html><html lang="${chinese ? 'zh-CN' : 'en'}"><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><meta name=color-scheme content="light dark"><title>Open Artifacts</title>
<style>body{margin:0;display:grid;min-height:100vh;place-items:center;background:transparent;color:canvastext;font:14px/20px system-ui,sans-serif}</style>
<p>${w.signingIn}</p>
<script>
(function () {
  var m = /(?:^|&)ticket=([^&]+)/.exec(location.hash.replace(/^#/, ''));
  if (!m) return;
  var ticket = decodeURIComponent(m[1]);
  var next = new URLSearchParams(location.search).get('next') || '/';
  var f = document.createElement('form');
  f.method = 'post';
  f.action = ${JSON.stringify(LOCAL_AUTH_PATH)};
  var t = document.createElement('input'); t.type = 'hidden'; t.name = 'ticket'; t.value = ticket;
  var n = document.createElement('input'); n.type = 'hidden'; n.name = 'next'; n.value = next;
  f.appendChild(t); f.appendChild(n);
  document.body.appendChild(f);
  f.submit();
})();
</script>
<noscript><p>${w.noScript}</p></noscript>`);
  }

  /** Serves the fragment redeem page (`LOCAL_AUTH_REDEEM_PATH`) on loopback, GET/HEAD only. */
  handleRedeem(req: IncomingMessage, res: ServerResponse, chinese: boolean): void {
    if (!isLoopbackAddress(req.socket?.remoteAddress)) {
      req.resume();
      res.writeHead(403, { 'Cache-Control': 'no-store', 'Content-Type': 'text/plain; charset=utf-8' }).end('Forbidden');
      return;
    }
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      req.resume();
      res.writeHead(405, { Allow: 'GET, HEAD', 'Cache-Control': 'no-store' }).end();
      return;
    }
    req.resume();
    this.sendRedeemPage(res, chinese);
  }

  private sweepTickets(): void {
    const now = this.now();
    for (const [ticket, entry] of this.tickets) {
      if (entry.until <= now) this.tickets.delete(ticket);
    }
  }
}
