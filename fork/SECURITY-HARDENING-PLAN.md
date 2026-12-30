# Open Artifacts Fork — Security & Safety Hardening Plan

**Upstream:** [`openartifactsai/open-artifacts`](https://github.com/openartifactsai/open-artifacts) (audited at `v0.40.5` / `v0.41.0` `main`)  
**Fork:** [`howard-bitruvian/open-artifacts`](https://github.com/howard-bitruvian/open-artifacts)  
**Status:** Planning — no runtime code changes applied yet.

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
- **Files:** `packages/daemon/src/daemon.ts`, `packages/daemon/src/paths.ts`, `packages/protocol/src/`, `packages/shell/`, `packages/library-page/`, `packages/harness-kit/src/`, `apps/desktop/src/`.
- **Changes:**
  1. **Per-boot browser session credential:** When `Daemon` starts, generate a random 256-bit `browserSecret`.
     - When serving `/` (home page) or `/a/<id>` (Shell) on the daemon's own origin (never on `<id>.frame.localhost`, `<label>.type.localhost`, or `/__open-artifacts/health`), set an `HttpOnly; SameSite=Strict; Path=/` cookie (or inject a bootstrap secret scoped to the Shell/Home page via a one-time handoff/cookie + `X-Open-Artifacts-CSRF` header).
     - Note: verify how `apps/desktop` Electron views and remote `owner-access` HTTPS requests interact with this cookie/header so both local browsers and Desktop continue working seamlessly.
  2. **Tighten `writeAllowed()`:** Remove the bare `Origin`-only loopback bypass. Require **one of**:
     - `Authorization: Bearer <ownerToken>` (CLI / Desktop / trusted owner process),
     - valid `browserSecret` cookie + same-origin `Origin` + `Sec-Fetch-Site: same-origin` (daemon's own Home/Shell pages in the browser), or
     - `Authorization: Bearer <agentToken>` (for agent-permitted routes only).
  3. **Replace honor-system `x-open-artifacts-agent` with privilege-separated tokens:**
     - Issue two tokens in `daemon.json` (or derive an agent-scoped token handed to harness adapters / MCP / CLI when `HERMES_AGENT` or another agent env is detected): `ownerToken` and `agentToken`.
     - `agentDenied(req, act, site)` treats **any request authenticated with `agentToken` (or lacking verified owner credentials)** as non-owner — never relying on a caller-supplied opt-in header to restrict itself.
     - Owner wakes (`from.kind == "owner"` triggering `wake.deliver` → Hermes `ctx.inject_message`) require verified **owner** authentication (`browserSecret` or `ownerToken`).

#### B. Harden Hermes Plugin (`plugins/hermes/`)
- **Files:** `plugins/hermes/__init__.py`, `plugins/hermes/bridge.py`, `plugins/hermes/test/hermes.test.mjs`, `plugins/hermes/README.md` (and `.zh-CN.md`).
- **Changes:**
  1. **Keep `allow_gateway_injection: true` working safely:** Once (A) guarantees that only verified human-owner requests can emit `from.kind == "owner"` wakes, document the trust model clearly and add regression tests in `plugins/hermes/test/hermes.test.mjs` proving that forged loopback requests without owner auth are rejected (`403`) and never reach `ctx.inject_message`.
  2. **Scope `post_tool_call` (`agent.wrote`):** Track known artifact root directories returned by `Artifact` tool calls (and the configured `homeWorkspace`, default `~/OpenArtifacts`) in `plugins/hermes/__init__.py`, and only emit `agent.wrote` when the edited file falls within a known artifact root (or opt-in workspace artifact folder).
  3. **Slim build option (`scripts/build-skill.mjs`, `scripts/build-plugins.mjs`):** Add `--no-agent-plugins` (or `--only-agent-plugins hermes`) so Hermes-only builds skip bundling 15 unrelated agent wrappers into `vendor/agent-plugins/`.
  4. **Keychain for Send OAuth tokens (follow-up / optional in same PR or sibling PR):** Route `packages/daemon/src/send/tokens.ts` through `secret-store.ts` when `keyStorage === 'system'`, falling back to `0600` JSON only when `keyStorage === 'file'` or keychain is unavailable.

**Upstream PR Target:** `pr/loopback-auth-and-hermes-hardening` (100% upstreamable; update EN + zh-CN docs per `AGENTS.md`).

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

- **Audit and add clear, upfront telemetry disclosure** in every user-facing install/plugin doc that currently omits it:
  - `plugins/hermes/README.md` & `plugins/hermes/README.zh-CN.md` (currently has **zero** mention of statistics/telemetry).
  - `plugins/README.md` and other `plugins/*/README.md` files missing a telemetry note.
  - Output of `open-artifacts agents guide hermes` (and other guides): surface a concise one-line note linking to `docs/statistics.md` and showing `open-artifacts statistics off` / `OPEN_ARTIFACTS_STATISTICS=off` / `DO_NOT_TRACK=1`.
- **Open question for later:** Decide whether our fork (and/or an upstream proposal) should switch telemetry from passive-notice opt-out to explicit opt-in (`statistics: false` by default). Keep this decision tracked here until finalized.

**Upstream PR Target:** `pr/telemetry-disclosure-docs` (clean docs PR, EN + zh-CN).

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
- `packages/daemon/src/type-packages.ts`: inside `stagePackage()` / `installPackage()` (covers CLI `types install`, `types preview`, UI installs, URL/ZIP/GitHub installs).
- `packages/daemon/src/marketplaces.ts`: inside `installDirect()` (covers agent-triggered official marketplace installs via `Artifact { action: "quickstart" | "publish" }`).
- `packages/daemon/src/template-updates.ts`: inside automatic template update staging (`upToDate`), so **every updated version** is also re-scanned before replacing an installed template.

#### 2. Scanner Module (`packages/daemon/src/download-scanner.ts`)
- **What gets inspected:** Every text/code/config file in the downloaded package (`artifact-type.json`, `SKILL.md`, `reference/**/*.md`, `index.html`, `*.js`, `*.mjs`, `*.ts`, `*.sh`, `*.py`, starter templates, HTML comments, hidden/Unicode bidi characters). Binary files (images/fonts/WASM) are inventoried by path, MIME/magic bytes, and size, and unexpected executable/script binaries are flagged immediately.
- **Deterministic pre-checks (always run, even offline):**
  - Existing `instruction-steps.ts` findings (URLs, shell commands, scripts).
  - Bidi override / zero-width / hidden Unicode control-character detection.
  - Unexpected file extensions (`.sh`, `.command`, `.exe`, `.dylib`, `.so`, `.wasm` in a template that shouldn't ship binaries).
- **AI Semantic Scan:**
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
- **Digest caching:** Store scan reports in `~/.agents/open-artifacts/scan-cache/<sha256>.json` (`0600`) keyed by content digest + scanner prompt version so re-checking the exact same unmodified package doesn't waste tokens.
- **Policy gates:**
  - `safe`: Allow installation (or silent official-template install/update if otherwise permitted).
  - `warn`: **Block silent/agent auto-install & auto-update**; show findings in UI/CLI and require explicit human confirmation (`--allow-warnings` or UI approval).
  - `block`: Refuse installation by default; require explicit human force-override in terminal/UI after showing exact file + evidence.
  - **No model available / scan error (fail-closed for auto-install):** If no AI model is configured or the scan call fails/times out, **never silently auto-install** — fall back to requiring explicit human approval with a clear notice that AI scanning could not run (plus the static `instruction-steps.ts` report).
- **Observability:** Audit-log every scan verdict in the daemon log and expose the scan report in `types.preview`, the Home/Templates install dialog, and `open-artifacts types install`.

**Upstream PR Target:** `pr/download-ai-security-scanner` (upstreamable; complements `instruction-steps.ts` without weakening `marketplace-signature.ts`).

---

## Workstream 4: Manual-Only Updates + Fork-Pinned Update Sources (Item 4)

**Requirements:**
1. **Keep update checking active** so users are notified when new releases exist.
2. **Make all updates strictly manual** (no silent auto-download or auto-swap of runtime or desktop binaries).
3. **Pin updates to our fork** — applied strictly via our `fork/` overlay so upstream PRs stay 100% free of fork pins.

### Part A — Upstreamable Changes (`pr/manual-updates-and-provenance`)

1. **Enforce manual-only runtime updates (`packages/daemon/src/runtime.ts`):**
   - Keep `effectivePolicy()` checking on schedule (`policy: 'prompt'`, never `'auto'`), so the UI/CLI notifies when a newer version is available.
   - Remove or gate silent `auto` installs (`autoInstalling` background trigger) behind explicit user confirmation, or reject `auto` from being set silently by adapters/legacy hooks (`hostUpdateRefusal` / `setPolicy`).
   - Keep `open-artifacts runtime update` and the Home page **Update** button working manually.
2. **Enforce manual-only Desktop updates (`apps/desktop/src/settings.ts`, `apps/desktop/src/app-update.ts`):**
   - Keep `appAutoCheck: true` (notifications work) and keep `appAutoDownload: false` strictly enforced (remove/disable unattended `follow()` auto-download without explicit user click).
3. **Verify npm provenance / attestations (`packages/daemon/src/runtime-download.ts` L240):**
   - Replace the placeholder `verified: false` ("attestation present, not verified") with real verification of the npm provenance bundle (or clearly surface an unverified warning / require `--allow-unverified-attestation` when verification fails).

### Part B — Fork-Only Overlay (`fork/` — NEVER Included in Upstream PRs)

Stored exclusively under `fork/` and applied only on the `fork` branch:
1. **Pin Desktop updater feed (`apps/desktop/src/app-update-feed.ts` L2):**
   - Override `UPDATE_REPOSITORY = 'howard-bitruvian/open-artifacts'` (via `fork/patches/001-pin-desktop-updater.patch`).
2. **Pin Runtime updater source (`packages/protocol/src/runtime.ts`, `packages/daemon/src/runtime.ts`, `packages/daemon/src/runtime-download.ts`, `packages/daemon/src/changelog.ts`):**
   - Point `RUNTIME_PACKAGE` / update check URL to our fork's npm package or GitHub Releases of `howard-bitruvian/open-artifacts` (via `fork/patches/002-pin-runtime-updates.patch`) so `open-artifacts runtime check` and `runtime update` never pull unhardened upstream builds over our hardened fork.
3. **Pin Hermes plugin distribution (optional):**
   - If we publish a prebuilt Hermes plugin repo (e.g., `howard-bitruvian/open-artifacts-hermes`), override `PLUGIN_REPOS.hermes.repo` in `fork/patches/003-pin-plugin-repos.patch`. For local use, symlinking `dist/plugins/hermes` directly needs no separate repo.
4. **Automated PR hygiene check (`fork/check-pr-clean.mjs`):**
   - Runs before opening any upstream PR: verifies `git diff --name-only main..HEAD` contains no `fork/` files and `git diff main..HEAD` introduces no fork-specific repo/package identifiers (`howard-bitruvian`).

---

## Execution Order & Verification Plan

| Phase | Branch | Scope | Key Verification |
| --- | --- | --- | --- |
| **Phase 1** | `pr/telemetry-disclosure-docs` | Add clear telemetry disclosure to Hermes & plugin READMEs / guides (EN + zh-CN) | Docs review + `npm run check` |
| **Phase 2** | `pr/loopback-auth-and-hermes-hardening` | Split owner/agent daemon auth, browser CSRF/session cookie, fix `writeAllowed` & `agentDenied`, scope `agent.wrote`, `--no-agent-plugins` build flag, keep `allow_gateway_injection: true` safe | `npm run typecheck`, `npm run test:unit`, `npm run test:integration`, `node --test plugins/hermes/test/hermes.test.mjs`, new negative tests proving forged loopback `Origin` returns `403` and cannot trigger `wake.deliver` |
| **Phase 3** | `pr/manual-updates-and-provenance` | Manual-only runtime & Desktop updates (checks kept on) + provenance verification | `npm run test:packaging`, `apps/desktop` `npm run check`, unit tests for `runtime.ts` / `runtime-download.ts` |
| **Phase 4** | `pr/download-ai-security-scanner` | AI security scanner hooked into `stagePackage`, `installDirect`, and `template-updates.ts` (keeping default `allowedMarketplaces`) | Unit tests with mock `ModelService` covering `safe`/`warn`/`block`/offline-fail-closed + prompt-injection fixtures + digest cache |
| **Phase 5** | `fork` | Create `fork/config.json`, `fork/patches/*`, `fork/apply.mjs`, `fork/check-pr-clean.mjs`; integrate Phases 1–4 onto `fork`; build & symlink Hermes plugin locally | `node fork/check-pr-clean.mjs` on every `pr/*` branch; full `npm run build && node scripts/build-plugins.mjs --only hermes`; live smoke test in Hermes |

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
