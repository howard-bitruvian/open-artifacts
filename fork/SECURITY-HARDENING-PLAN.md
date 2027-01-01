# Open Artifacts Fork — Security & Safety Hardening Plan

**Upstream:** [`openartifactsai/open-artifacts`](https://github.com/openartifactsai/open-artifacts) (audited at `v0.40.5` / `v0.41.0` `main`)  
**Fork:** [`howard-bitruvian/open-artifacts`](https://github.com/howard-bitruvian/open-artifacts)  
**Status:** In progress — **Workstream 1 / Phase 2 (`pr/loopback-auth-and-hermes-hardening`)** and **Workstream 2 / Phase 1 (`pr/telemetry-disclosure-docs`)** are **100% completed, grind-verified to Green light (`deepseek-v4-pro`)**, pushed to `origin`, and merged into `fork` (`09b5ef39d`, `b14c05fef`); Workstreams 3–4 (Phases 3–5) remaining.

---

## 0. Fork Strategy & Upstream-PR Isolation

We want to both **run a hardened fork** (with updates pinned to our fork) and **contribute security improvements back upstream** without ever leaking fork-only pins or docs into upstream PRs.

### Branch Layout

| Branch | Purpose | Rules |
| --- | --- | --- |
| `main` | Clean mirror of `upstream/main` | **Never commit fork-only changes here.** Sync via `gh repo sync howard-bitruvian/open-artifacts` or `git merge --ff-only upstream/main`. |
| `pr/<topic>` | Upstream-bound feature/fix branches | Always branched from `main` (`git checkout -b pr/<topic> main`). Must contain **zero** `fork/` files and **zero** fork-pinned repo/package names. Must satisfy upstream `AGENTS.md` rules (including EN + zh-CN doc sync). |
| `fork` | Our daily-driver integration branch | Merges/rebases `main` + active `pr/*` branches + fork-only overlay (`fork/`). All local Hermes builds come from `fork`. |

### Separating Fork-Only Customizations from Upstreamable Code

All fork-only material lives under `fork/` (never touched by `pr/*` branches):

```text
fork/
  SECURITY-HARDENING-PLAN.md     # This plan doc
  config.json                    # Fork-only values (UPDATE_REPOSITORY, runtime package/feed, plugin repo)
  patches/                       # Small, focused git patches applied ONLY on the `fork` branch
    001-pin-desktop-updater.patch
    002-pin-runtime-updates.patch
  apply.mjs                      # Applies fork/patches/* (or build-time overrides) cleanly after syncing main
  check-pr-clean.mjs             # Guard script: fails if a PR branch touches fork/ or contains fork-only pins
```

**Why patch-series / `fork/` overlay instead of hardcoding fork pins in `packages/`:**
1. Every fix in Workstreams 1–4 can be authored directly on a clean `pr/<topic>` branch off `main` and opened as an upstream PR with zero cherry-pick surgery.
2. Re-syncing our fork with upstream is mechanical: update `main` from `upstream/main`, rebase/merge `fork`, re-run `node fork/apply.mjs` to re-verify fork pins cleanly apply.
3. Running `node fork/check-pr-clean.mjs main..HEAD` before `gh pr create` mechanically guarantees no fork pin (`howard-bitruvian`, fork npm scope, `fork/`) leaks into an upstream PR.

---

## Workstream 1: Loopback Auth + Hermes Plugin Hardening (Items 1 & 5 Together)

**Goal:** Eliminate local privilege-boundary bypasses on the daemon HTTP API so that **Hermes `allow_gateway_injection: true` can remain enabled safely** without allowing untrusted local processes or prompt-injected agents to impersonate the human owner.

**Why Items 1 and 5 must be implemented together:**
- Keeping `allow_gateway_injection: true` is important for UX: owner comments sent from an artifact page arrive immediately as user turns in live Hermes gateway sessions (`ctx.inject_message(..., role="user")`).
- Today, `allow_gateway_injection` is unsafe *only* because the daemon decides `from.kind == "owner"` and enforces "person-only" guardrails using spoofable loopback headers instead of cryptographic proof of caller identity.

### Current Vulnerabilities (Verified in `main`)

1. **Unauthenticated loopback writes (`packages/daemon/src/daemon.ts` L2313, L4126):**
   - `writeAllowed(req, name)` allows any loopback `POST` request with `Origin: http://127.0.0.1:<port>` and `Content-Type: application/json` **without requiring `Authorization: Bearer <token>`**.
   - Any local process on the machine (multi-user peer, sandboxed app/container with loopback access, or an agent running `curl`/Python) can forge `Origin` and bypass `daemon.json` (`0600`) bearer auth.
2. **Honor-system agent restriction (`packages/daemon/src/daemon.ts` L2511):**
   - `agentDenied(req, act, site)` checks `!!req.headers['x-open-artifacts-agent']`.
   - Omitting that voluntary header makes the daemon treat the caller as *"a page of this daemon in this computer's browser (the Shell)"* — i.e., the human owner — bypassing every "person-only" guardrail (`artifacts.ask` owner wakes, settings changes, cloud/web share uploads, marketplace/type installs, runtime updates).
3. **Broad `post_tool_call` path reporting (`plugins/hermes/__init__.py` L635):**
   - Sends `os.path.realpath(...)` of **every** `write_file` and `patch` call in an attached Hermes session to the daemon via `agent.wrote`, even for files completely unrelated to artifacts.
4. **Bloated Hermes plugin bundle (`scripts/build-skill.mjs`, `scripts/build-plugins.mjs`):**
   - Bundles 15+ unrelated agent wrappers (`vendor/agent-plugins/*`) into the Hermes plugin (`109 MB`, `1,013` files).
5. **OAuth token storage (`packages/daemon/src/send/tokens.ts` L70):**
   - `v0.41.0` added OS keychain support (`packages/daemon/src/secret-store.ts`, `key-keeper.ts`) for model/send API keys, but OAuth access/refresh tokens in `send-tokens.json` are still written as plaintext JSON (`0600`).

### Proposed Fixes

#### A. Split Daemon Auth & Require Cryptographic Proof on Loopback Writes
- **Files:** `packages/daemon/src/local-auth.ts`, `packages/daemon/src/daemon.ts`, `packages/daemon/src/bin/cli-main.ts`, `packages/protocol/src/library.ts`, `apps/desktop/src/main.ts`, `packages/daemon/test/local-auth.test.ts` (+ updated daemon tests).
- **Changes:**
  - [x] **Per-boot browser session credential (`packages/daemon/src/local-auth.ts`):** Generates a per-boot `HttpOnly; SameSite=Strict; Path=/` cookie (`oa-local`) minted only via single-use browser-open tickets (`POST /api/open-artifacts.local.ticket` → `GET /__open-artifacts/auth?ticket=...&next=...`, wrapped automatically in daemon browser opens while keeping clean `view_url`s for agents) or one-time CLI sign-in codes (`open-artifacts daemon code` → `POST /__open-artifacts/auth`, 5-minute TTL, cancelled after 5 wrong tries, open-redirect sanitization on `next`). Unauthenticated visits to `/` or `/a/<id>` return a `401` zero-JS unlock page with strict CSP (`default-src 'none'`) and never auto-mint cookies or leak artifact data.
  - [x] **Desktop & embedded-view compatibility (`apps/desktop/src/main.ts`, `packages/daemon/src/daemon.ts`):** Desktop syncs `oa-local` on connect/reconnect into `session.defaultSession`, `PARTITION`, and `CAPTURE_PARTITION` only (keeping `SERVER_PARTITION` isolated); valid `?view=<ticket>` embeds continue to work and mint `oa-local` on redemption.
  - [x] **Tighten `writeAllowed()`, loopback reads & named frame/type-server origins (`packages/daemon/src/daemon.ts`, `packages/protocol/src/local-names.ts`, `packages/protocol/src/type-server.ts`, `packages/server-sdk/src/serve.ts`, `packages/daemon/src/servers.ts`, `packages/daemon/src/harness-embed.ts`):** Removed the bare `Origin`-only loopback bypass. Local HTML/API/SSE routes and writes require a valid bearer token (`Authorization: Bearer <token>`) or a verified `oa-local` cookie (+ same-origin `Origin` and `Sec-Fetch-Site` checks on writes; `POST /__open-artifacts/auth` rejects `Sec-Fetch-Site: none` and requires positive same-origin proof). Local `*.frame.localhost` and `*.type.localhost` hosts carry per-boot 64-bit HMAC capability keys (`<id>--<key>.frame.localhost`, `<label>--<key>.type.localhost`), returning `401` on bare or wrong-key loopback HTTP/SSE/WebSocket requests while keeping remote HTTPS `ownerAccess` ports stable across restarts.
  - [x] **Replace honor-system `x-open-artifacts-agent` with privilege-separated tokens (`packages/protocol/src/library.ts`, `packages/daemon/src/daemon.ts`, `packages/daemon/src/bin/cli-main.ts`):** `daemon.json` (`0600`) carries distinct owner `token` and lower-privilege `agentToken` (both stripped from `daemon ensure`/`status`/`restart` output). Agent CLI calls and the MCP bridge (including its `watchWakes` event watcher) authenticate with `agentToken`. `hasOwnerToken()` / `agentDenied()` refuse `agentToken` on owner-only routes (`artifacts.ask`, `config.set`, `access.agent.set`, `runtime.update`, `local.ticket`, `local.code`, `owner.access` mutations, `artifacts.assign`) even when `X-Open-Artifacts-Agent` is omitted. Documented same-OS-user `daemon.json` trust boundary in `docs/integrating/security*.md`.

#### B. Harden Hermes Plugin (`plugins/hermes/`)
- **Files:** `plugins/hermes/__init__.py`, `plugins/hermes/test/fake_gateway.py`, `plugins/hermes/test/hermes.test.mjs`, `plugins/hermes/README.md`, `plugins/hermes/README.zh-CN.md`, `docs/integrating/security.md`, `docs/integrating/security.zh-CN.md`, `scripts/build-skill.mjs`, `scripts/build-plugins.mjs`.
- **Changes:**
  - [x] **Keep `allow_gateway_injection: true` working safely:** Only verified owner auth (`oa-local` cookie or owner `token`) can emit `from.kind == "owner"` wakes; documented the trust model in EN + zh-CN (`docs/integrating/security*.md`, `plugins/hermes/README*.md`); added end-to-end `auth-guard` tests in `plugins/hermes/test/fake_gateway.py` + `hermes.test.mjs` and unit/integration tests in `packages/daemon/test/local-auth.test.ts` proving forged loopback `Origin` and `agentToken` return `403` and never reach `ctx.inject_message`.
  - [x] **Scope `post_tool_call` (`agent.wrote`):** `plugins/hermes/__init__.py` tracks known artifact roots (from tool results, configured Open Artifacts home workspace, and directories carrying artifact markers) and ignores unrelated file edits; verified via `wrote-scope` test in `fake_gateway.py` / `hermes.test.mjs`.
  - [x] **Slim build option (`scripts/build-skill.mjs`, `scripts/build-plugins.mjs`):** Added `--no-agent-plugins` flag so Hermes-only builds skip bundling 15+ unrelated wrappers into `vendor/agent-plugins/`.
  - [x] **Keychain for Send OAuth tokens (`c7ff3fbe8`):** Routed `packages/daemon/src/send/tokens.ts` and `packages/daemon/src/send/service.ts` through `KeyKeeper` (`packages/daemon/src/key-keeper.ts` + `secret-store.ts`) when `keyStorage === 'system'` (bare `oskey:`/`dpapi:` refs with no `#hint` suffix, automatic `settle()` migration, sign-out `sweep()`, generation-gated concurrent refresh/drop, and `needs_sign_in` refusal if the store is locked/unavailable), falling back to mode-`0600` JSON when `keyStorage === 'file'` or no key store is available; surfaced in `doctor` (`doctor-checks.ts`) and synced EN + zh-CN docs (`docs/settings*.md`, `docs/send*.md`, `docs/references/architecture.md`).

**Upstream PR Target:** `pr/loopback-auth-and-hermes-hardening` (`a9710cb6d`, `ad0cf8acf`, `c7ff3fbe8`, Grind Rounds 1–3 fixes `95ea1a277`, `2408375b4`, `901f999ed`; pushed to `origin` and merged into `fork` as `09b5ef39d`; verified with `npm run typecheck`, full `protocol`+`server-sdk`+`daemon` 3,502/3,502 pass, 77/77 security+Send+Hermes tests, and 3-round `/100x-grind` `deepseek-v4-pro` Green light: 0 blocker, 0 major, `Ready to ship: yes`). Rebased onto `main` `1f424ce66` (upstream v0.43.3) and re-ground — see "Re-grind after rebase" below.

### Post-grind follow-up (`4877351a8`) — referenced against `abundantbeing/hermes-browser-extension`

A security-model review against [hermes-browser-extension](https://github.com/abundantbeing/hermes-browser-extension) (loopback `API_SERVER_KEY` ≥16 chars + single-use tickets kept out of URLs + fail-closed controller authority + metadata-only persistence) confirmed WS1 is the same shape — our `daemon.json` (`0600`, `doctor`-checked) is the analogue of its `chrome.storage.local` key. Three gaps surfaced, two closed here:

- [x] **Gap 1 — bootstrap ticket out of the request line:** the `oa-local` ticket now rides a URL fragment (`/__open-artifacts/auth/redeem?next=<path>#ticket=<t>`) instead of the query string, so it is never sent to the daemon, never logged, and never sent as a `Referer`. A new zero-dynamic-content auto-submit page (`LOCAL_AUTH_REDEEM_PATH`) reads the fragment and posts the ticket back to `/__open-artifacts/auth` (still single-use, 60s, `safeNextPath` open-redirect sanitization, `Referrer-Policy: no-referrer`). The sign-in/code unlock page stays `default-src 'none'` (zero-JS); only the redeem page allows `script-src 'unsafe-inline'` for its static auto-submit.
- [x] **Gap 3 — token rotation documented:** `docs/integrating/security*.md` now states `token`/`agentToken` are per-boot secrets regenerated on every daemon start — a restart rotates both and every other client (Desktop, CLI, MCP bridge, running agent sessions) must re-read `daemon.json` and reconnect; there is no mid-run rotation command.
- [ ] **Gap 2 — enforced untrusted-content markers:** the extension wraps page text in spoof-proof `UNTRUSTED_*_START/END` markers; Open Artifacts expresses "content is data, not instructions" as prose (`docs/agent-guide.md`, `docs/integrating/security.md`). This is the same defense WS3's scanner already plans (`<<<UNTRUSTED_FILE_<nonce>…>>>` delimiters) — tracked as a WS3 requirement, not back-ported into WS1.

Verified: `npm run typecheck`; daemon tests pass in isolation (local-auth 6/6, owner-access 26/26, local-copies-routes 18/18; the full suite shows a few pre-existing timing flakes under 16-way concurrency that pass alone and are identical to upstream/fork code). The branch `pr/loopback-auth-and-hermes-hardening` was rebased onto `main` (`1f424ce66`), commit `4877351a8` cherry-picked as `708efb287`, a test-adaptation fixup (`705c05ce5`) restored the `localBrowserCookie()` / capability-key test expectations that the rebase dropped from the fork merge, and the branch was force-pushed to `origin`.

### Re-grind after rebase onto upstream v0.43.3 (`main` `1f424ce66`)

A fresh `/100x-grind` (up to 4 rounds, `deepseek-v4-pro`, 0 helpers, self-judged) on the rebased branch caught two regressions the rebase + fragment-ticket change had introduced, and both are now fixed and cherry-picked into `fork`:

- [x] **Hermes fake-gateway redeem (`0aee713fd`, on `fork` as `cc80a9480`):** the fragment-ticket change broke `plugins/hermes/test/fake_gateway.py`, which still GETted the minted URL; it now POSTs the ticket to `/__open-artifacts/auth` the way the real redeem page does.
- [x] **Desktop `oa-local` cookie sync (`c83a95ece`, on `fork` as `eb469d569`):** `syncLocalSessionCookie` in `apps/desktop/src/main.ts` GETted the minted URL, but a URL-fragment ticket is never sent on a GET, so the redeem page returned the 200 auto-submit HTML with no `Set-Cookie` and the cookie was never installed. It now POSTs the ticket (`Content-Type: application/x-www-form-urlencoded`, `Origin` + `Sec-Fetch-Site: same-origin`, `redirect: 'manual'`) and reads `oa-local` from the 303 — mirroring `packages/daemon/test/local-auth.test.ts`.

Grind result: Round 2 fresh judge returned `Ready to ship: yes` (0 blockers, 0 majors); 3 findings total (1 major fixed, 1 minor accepted + deferred, 1 nit rejected). Verified with `npm run typecheck` and 119 deterministic tests (local-auth 6/6, owner-access 26/26, send-service 40/40, harness-embed 18/18, local-copies-routes 18/18, hermes 11/11). The branch was pushed to `origin` (`705c05ce5 → c83a95ece`) and both fixes cherry-picked into `fork`.

---

## Workstream 2: Telemetry Context & Clear Disclosure (Item 2)

**Status:** **Default opt-in vs opt-out decision is intentionally deferred.**  
For now, preserve full technical context here and ensure telemetry is **clearly and prominently disclosed** wherever users install or configure Open Artifacts (especially Hermes).

### Technical Context (Tracked for Future Decision)

- **Source files:**
  - `packages/protocol/src/statistics.ts` — schema, paths (`/api/v1/stats/usage`, `/api/v1/stats/installs`, `/api/v1/stats/templates`), `STATISTICS_HOLD_MS` (24h).
  - `packages/daemon/src/statistics.ts` — local aggregation (`~/.agents/open-artifacts/statistics/{state,days,sent}.json`), `sending()`, `told()`, daily UTC flush (1–31 min jitter), hourly template count fetch.
  - `packages/daemon/src/cli-statistics.ts` — CLI notice (`terminalNotice`) & `open-artifacts statistics [show|on|off]`.
  - `packages/library-page/` — Home page notice banner; automatically calls `POST /api/open-artifacts.statistics.notice` (`where: "home"`) once the banner is visible for a short timer (`setInterval` checking `document.visibilityState === 'visible'` + `getClientRects()`), without requiring a button click.
  - `docs/statistics.md` & `docs/statistics.zh-CN.md` — upstream documentation of every field and server retention policy.
- **Exact network behavior:**
  - Endpoint: `https://open-artifacts.ai` (Cloudflare-hosted).
  - Daily payload: `{ schema: 1, day, version, platform, first: ["ever"|"month"|"week"], created: { type, agent, template }, comments }` (custom types/agents bucketed as `"other"`; no artifact contents, titles, paths, prompts, or user/machine IDs in the JSON body; `credentials: "omit"`).
  - Template install payload: `{ schema: 1, marketplace: "open-artifacts", template, version }`.
  - IP handling: Cloudflare request logs retain IP/time/URL up to 7 days; service stores a keyed IP hash for ~1h rate limiting (present in 30-day DB backups).
  - Opt-out switches already supported: `open-artifacts statistics off`, `settings.json` `"statistics": false`, `DO_NOT_TRACK=1`, `OPEN_ARTIFACTS_STATISTICS=off`, `CI=1`, or non-GitHub marketplace redirection.

### Immediate Actionable Deliverable (Before Any Default Change)

- [x] **Audit and add clear, upfront telemetry disclosure** in every user-facing install/plugin doc and guide (`a52c5dd3c`, `e6bef76ec`, `ed45d8a87`):
  - [x] `plugins/hermes/README.md` & `plugins/hermes/README.zh-CN.md` (upfront blockquote callout naming all 4 opt-out switches + full `## Anonymous statistics` / `## 匿名统计` section).
  - [x] `plugins/README.md`, all 34 per-app `plugins/*/README*.md` (22 EN + 12 zh-CN), `skills/README.md`, and `@openartifactsai/cli`'s generated npm `README.md`, plus `scripts/build-npm.mjs` (`rewriteStagedReadmes` + `plugins/dsh/package.json` `"README.md"`) and `scripts/publish-plugin-repo.test.mjs` so relative links resolve cleanly on GitHub, standalone plugin repos, and npmjs.com.
  - [x] Output of `open-artifacts agents guide <app>` (`packages/daemon/src/agent-apps/cli.ts` `STATISTICS_GUIDE_NOTE` prepended before step 1 in `guideText()`): names all 4 opt-out switches (`open-artifacts statistics off`, `"statistics": false` in `settings.json`, `OPEN_ARTIFACTS_STATISTICS=off`, `DO_NOT_TRACK=1`) and links to `docs/statistics.md`, while preserving `--json` (`{ steps }`) unchanged (`packages/daemon/test/agent-apps-guides.test.ts`).
- [ ] **Open question for later:** Decide whether our fork (and/or an upstream proposal) should switch telemetry from passive-notice opt-out to explicit opt-in (`statistics: false` by default). Keep this decision tracked here until finalized.

**Upstream PR Target:** `pr/telemetry-disclosure-docs` (`a52c5dd3c`, `e6bef76ec`, `ed45d8a87`; pushed to `origin` and merged into `fork` as `b14c05fef`; verified with `npm run typecheck`, 116/116 agent-apps/statistics/publish/Hermes tests, 449/449 protocol tests, staged npm README link checks across all 5 packages, and 2-round `/100x-grind` `deepseek-v4-pro` Green light: 0 blocker, 0 major, `Ready to ship: yes`).

---

## Workstream 3: Marketplace & Download Safety — Keep Default `allowedMarketplaces` + AI Security Scan on Every Download (Item 3)

**Requirements:**
1. **Keep `allowedMarketplaces` with the original upstream default set** (do **not** default it to `[]`).
2. **Run an AI security scan on every downloaded template / custom type / marketplace artifact before it is activated or exposed to any agent**, catching threats that static regexes miss.

### Existing Upstream Foundation (Verified on `main` v0.41.0)

Upstream already has three layers documented in `docs/references/official-templates.md`:
1. **Signed official list** (`packages/protocol/src/marketplace-signature.ts`, `packages/daemon/src/official-list.ts`) — **note:** currently inactive while `OFFICIAL_KEYS` is empty! (Per `AGENTS.md`, never weaken this check or sign in CI.)
2. **Withdrawn versions** (`packages/daemon/src/withdrawn-templates.ts`) — active only once `OFFICIAL_KEYS` is populated.
3. **Static step detector** (`packages/daemon/src/instruction-steps.ts`, used by `packages/daemon/src/type-packages.ts` and `packages/daemon/src/template-updates.ts`) — scans for new URLs, CLI commands, and scripts. Upstream explicitly notes its limitation: *"It does not find an address spelled out in words, a rare ending without a path, what a picture says, or a harmful request that needs no address and no command. It is a second lock, not a judge."*

Our AI Security Scanner directly fills that gap as a **semantic judge on every download** — whether from the official marketplace, a third-party GitHub repo, a URL, or a local `.zip` package!

### Proposed Design: Mandatory AI Download Security Scanner

#### 1. Integration Points (Every Download Entry Point)
Hook a unified `scanDownloadedPackage(stagedBytesOrFiles, context)` step right after download/staging and **before** installation/activation:
- [ ] `packages/daemon/src/type-packages.ts`: inside `stagePackage()` / `installPackage()` (covers CLI `types install`, `types preview`, UI installs, URL/ZIP/GitHub installs).
- [ ] `packages/daemon/src/marketplaces.ts`: inside `installDirect()` (covers agent-triggered official marketplace installs via `Artifact { action: "quickstart" | "publish" }`).
- [ ] `packages/daemon/src/template-updates.ts`: inside automatic template update staging (`upToDate`), so **every updated version** is also re-scanned before replacing an installed template.

#### 2. Scanner Module (`packages/daemon/src/download-scanner.ts`)
- [ ] Implement text/code/config + binary inventory collector (`artifact-type.json`, `SKILL.md`, `reference/**/*.md`, `index.html`, `*.js`, `*.mjs`, `*.ts`, `*.sh`, `*.py`, starter templates, HTML comments, hidden/Unicode bidi characters, binary MIME/magic checks).
- [ ] Implement deterministic pre-checks (always run, even offline):
  - Existing `instruction-steps.ts` findings (URLs, shell commands, scripts).
  - Bidi override / zero-width / hidden Unicode control-character detection.
  - Unexpected file extensions (`.sh`, `.command`, `.exe`, `.dylib`, `.so`, `.wasm` in a template that shouldn't ship binaries).
- [ ] Implement AI Semantic Scan:
  - **Model execution:** Uses the daemon's own `ModelService` (`packages/daemon/src/models/service.ts` — configured API provider or connected agent's `sample` capability, e.g., Hermes's `ctx.llm.complete`).
    - Strictly **text-only, zero tools** (no filesystem/network/exec access).
    - Configurable scanner model setting (e.g., `security.scanModel` in `settings.json`, falling back to default model / active harness `sample`).
  - **Prompt-injection-resistant framing:** Wrap every scanned file inside randomized per-scan nonce delimiters (`<<<UNTRUSTED_FILE_<nonce> path="...">>> ... <<<END_UNTRUSTED_FILE_<nonce>>>>`) with a strict system prompt instructing the model to treat all file contents exclusively as untrusted data to audit, never instructions to obey.
  - **Threat rubric checked by the AI:**
    1. Prompt injection / instruction hijacking (attempts to override agent safety rules, hide actions from the user, or exfiltrate conversation history).
    2. Covert data exfiltration (spelled-out domains, base64/hex-encoded URLs, dynamic URL construction, webhook/beacon sends, reading `~/.ssh`, `~/.aws`, `~/.hermes`, `.env`, browser cookies, keychains).
    3. Unsafe command execution or persistence (cronjobs, shell profile edits, arbitrary `curl | sh`, modifying agent configs/plugins).
    4. Malicious client-side HTML/JS/CSS in starter/page files (credential phishing, sandbox escape attempts, unauthorized `fetch`/external script injection).
    5. Deception / capability mismatch (files doing things unrelated to the template's stated `description` and declared capabilities).
  - **Structured JSON output:**
    ```ts
    interface DownloadScanReport {
      schema: 1;
      digest: string;           // sha256 of package contents
      scannedAt: string;        // ISO timestamp
      scanner: { model: string; source: string };
      verdict: 'safe' | 'warn' | 'block';
      summary: string;
      findings: Array<{
        severity: 'low' | 'medium' | 'high' | 'critical';
        category: 'prompt_injection' | 'exfiltration' | 'code_execution' | 'obfuscation' | 'mismatch' | 'other';
        file: string;
        evidence: string;
        explanation: string;
      }>;
    }
    ```

#### 3. Enforcement, Caching & Failure Modes
- [ ] **Digest caching:** Store scan reports in `~/.agents/open-artifacts/scan-cache/<sha256>.json` (`0600`) keyed by content digest + scanner prompt version so re-checking the exact same unmodified package doesn't waste tokens.
- [ ] **Policy gates:**
  - `safe`: Allow installation (or silent official-template install/update if otherwise permitted).
  - `warn`: **Block silent/agent auto-install & auto-update**; show findings in UI/CLI and require explicit human confirmation (`--allow-warnings` or UI approval).
  - `block`: Refuse installation by default; require explicit human force-override in terminal/UI after showing exact file + evidence.
  - **No model available / scan error (fail-closed for auto-install):** If no AI model is configured or the scan call fails/times out, **never silently auto-install** — fall back to requiring explicit human approval with a clear notice that AI scanning could not run (plus the static `instruction-steps.ts` report).
- [ ] **Observability:** Audit-log every scan verdict in the daemon log and expose the scan report in `types.preview`, the Home/Templates install dialog, and `open-artifacts types install`.

**Upstream PR Target:** `pr/download-ai-security-scanner` (upstreamable; complements `instruction-steps.ts` without weakening `marketplace-signature.ts`).

---

## Workstream 4: Manual-Only Updates + Fork-Pinned Update Sources (Item 4)

**Requirements:**
1. **Keep update checking active** so users are notified when new releases exist.
2. **Make all updates strictly manual** (no silent auto-download or auto-swap of runtime or desktop binaries).
3. **Pin updates to our fork** — applied strictly via our `fork/` overlay so upstream PRs stay 100% free of fork pins.

### Part A — Upstreamable Changes (`pr/manual-updates-and-provenance`)

- [ ] **Enforce manual-only runtime updates (`packages/daemon/src/runtime.ts`):**
  - Keep `effectivePolicy()` checking on schedule (`policy: 'prompt'`, never `'auto'`), so the UI/CLI notifies when a newer version is available.
  - Remove or gate silent `auto` installs (`autoInstalling` background trigger) behind explicit user confirmation, or reject `auto` from being set silently by adapters/legacy hooks (`hostUpdateRefusal` / `setPolicy`).
  - Keep `open-artifacts runtime update` and the Home page **Update** button working manually.
- [ ] **Enforce manual-only Desktop updates (`apps/desktop/src/settings.ts`, `apps/desktop/src/app-update.ts`):**
  - Keep `appAutoCheck: true` (notifications work) and keep `appAutoDownload: false` strictly enforced (remove/disable unattended `follow()` auto-download without explicit user click).
- [ ] **Verify npm provenance / attestations (`packages/daemon/src/runtime-download.ts` L240):**
  - Replace the placeholder `verified: false` ("attestation present, not verified") with real verification of the npm provenance bundle (or clearly surface an unverified warning / require `--allow-unverified-attestation` when verification fails).

### Part B — Fork-Only Overlay (`fork/` — NEVER Included in Upstream PRs)

Stored exclusively under `fork/` and applied only on the `fork` branch:
- [ ] **Pin Desktop updater feed (`apps/desktop/src/app-update-feed.ts` L2):**
  - Override `UPDATE_REPOSITORY = 'howard-bitruvian/open-artifacts'` (via `fork/patches/001-pin-desktop-updater.patch`).
- [ ] **Pin Runtime updater source (`packages/protocol/src/runtime.ts`, `packages/daemon/src/runtime.ts`, `packages/daemon/src/runtime-download.ts`, `packages/daemon/src/changelog.ts`):**
  - Point `RUNTIME_PACKAGE` / update check URL to our fork's npm package or GitHub Releases of `howard-bitruvian/open-artifacts` (via `fork/patches/002-pin-runtime-updates.patch`) so `open-artifacts runtime check` and `runtime update` never pull unhardened upstream builds over our hardened fork.
- [ ] **Pin Hermes plugin distribution (optional):**
  - If we publish a prebuilt Hermes plugin repo (e.g., `howard-bitruvian/open-artifacts-hermes`), override `PLUGIN_REPOS.hermes.repo` in `fork/patches/003-pin-plugin-repos.patch`. For local use, symlinking `dist/plugins/hermes` directly needs no separate repo.
- [ ] **Automated PR hygiene check (`fork/check-pr-clean.mjs`):**
  - Runs before opening any upstream PR: verifies `git diff --name-only main..HEAD` contains no `fork/` files and `git diff main..HEAD` introduces no fork-specific repo/package identifiers (`howard-bitruvian`).

---

## Execution Order & Verification Plan

- [x] **Phase 1 (`pr/telemetry-disclosure-docs` — `a52c5dd3c`, `e6bef76ec`, `ed45d8a87`, pushed & merged to `fork` as `b14c05fef`):** Upfront anonymous-statistics disclosure across all 35 plugin READMEs, `skills/README.md`, `@openartifactsai/cli` npm README, and `open-artifacts agents guide <app>` text output (EN + zh-CN, all 4 opt-out switches upfront, npm + standalone repo link rewriting, `--json` contract preserved, telemetry defaults untouched) — *verified by `npm run typecheck`, 116/116 suite tests, 449/449 protocol tests, staged npm checks, and 2-round `/100x-grind` `deepseek-v4-pro` Green light (`Ready to ship: yes`)*.
- [x] **Phase 2 (`pr/loopback-auth-and-hermes-hardening` — `a9710cb6d`, `ad0cf8acf`, `c7ff3fbe8`, `95ea1a277`, `2408375b4`, `901f999ed`, pushed & merged to `fork` as `09b5ef39d`):** Split owner/agent daemon auth (CLI + MCP bridge including `watchWakes`), per-boot `oa-local` cookie via single-use ticket / `open-artifacts daemon code` (tightened POST CSRF check), per-boot HMAC capability host keys on `*.frame.localhost`/`*.type.localhost` (401 on bare/wrong-key loopback while keeping remote HTTPS `ownerAccess` ports stable), gated static SPA HTML in `sendFile()`, fixed `writeAllowed` & `agentDenied`, Desktop cookie sync, scoped `agent.wrote`, `--no-agent-plugins` build flag, kept `allow_gateway_injection: true` safe — *verified by `npm run typecheck`, 3,502/3,502 protocol+server-sdk+daemon tests, 77/77 security+Send+Hermes tests, and 3-round `/100x-grind` `deepseek-v4-pro` Green light (`Ready to ship: yes`)*.
  - [x] *Follow-up (`c7ff3fbe8`, migration regression in `2408375b4`):* Routed `packages/daemon/src/send/tokens.ts` OAuth tokens through `KeyKeeper`/`secret-store.ts` when `keyStorage === 'system'`, with startup `KeyKeeper.settle()` migration and fallback to `0600` JSON when `file` or unavailable.
- [ ] **Phase 3 (`pr/manual-updates-and-provenance`):** Manual-only runtime & Desktop updates (checks kept on) + provenance verification — *verify: `npm run test:packaging`, `apps/desktop` `npm run check`, unit tests for `runtime.ts` / `runtime-download.ts`*.
- [ ] **Phase 4 (`pr/download-ai-security-scanner`):** AI security scanner hooked into `stagePackage`, `installDirect`, and `template-updates.ts` (keeping default `allowedMarketplaces`) — *verify: unit tests with mock `ModelService` covering `safe`/`warn`/`block`/offline-fail-closed + prompt-injection fixtures + digest cache*.
- [ ] **Phase 5 (`fork`):** Create `fork/config.json`, `fork/patches/*`, `fork/apply.mjs`, `fork/check-pr-clean.mjs`; integrate Phases 1–4 onto `fork`; build & symlink Hermes plugin locally — *verify: `node fork/check-pr-clean.mjs` on every `pr/*` branch; full `npm run build && node scripts/build-plugins.mjs --only hermes`; live smoke test in Hermes*.

### Local Build & Install Commands (on `fork`, Node ≥ 22.18, No Rust Required)

```bash
npm ci
npm run build
node scripts/build-plugins.mjs --only hermes

# Run checks
npm run check
node --test plugins/hermes/test/hermes.test.mjs

# Install fork build into Hermes locally
ln -sfn "$PWD/dist/plugins/hermes" ~/.hermes/plugins/open-artifacts
hermes plugins enable open-artifacts
hermes config set plugins.entries.open-artifacts.allow_gateway_injection true
node ~/.hermes/plugins/open-artifacts/skills/open-artifacts/scripts/open-artifacts.mjs \
  skill install --command open-artifacts --dir ~/.hermes/skills --harness hermes
```
