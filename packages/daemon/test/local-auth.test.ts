/**
 * Loopback authentication & privilege-separation tests:
 *  - Unauthenticated loopback requests cannot read pages/API or forge writes via spoofed Origin headers.
 *  - Single-use tickets (`local.ticket` -> `/__open-artifacts/auth`) and one-time codes (`local.code`) mint the
 *    per-boot `oa-local` HttpOnly SameSite=Strict cookie; open-redirect targets are sanitized; tickets are single-use;
 *    codes cancel after 5 wrong tries.
 *  - Lower-privilege `agentToken` callers cannot impersonate the owner even when omitting `X-Open-Artifacts-Agent`
 *    (specifically refused on `artifacts.ask`, `config.set`, `access.agent.set`, `local.ticket`, `local.code`,
 *    `owner.access` mutations, and `runtime.update`).
 */

import assert from 'node:assert/strict';
import { mkdirSync, writeFileSync } from 'node:fs';
import { request as httpRequest, type IncomingHttpHeaders } from 'node:http';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { LIBRARY_ROUTES as R, type DaemonState } from '@openartifactsai/protocol';
import { readDaemon } from '../src/client.ts';
import { startDaemon, type Daemon } from '../src/daemon.ts';
import { LOCAL_AUTH_PATH, LOCAL_AUTH_REDEEM_PATH, LOCAL_SESSION_COOKIE } from '../src/local-auth.ts';
import './helpers.ts';
import { tempDir } from './helpers.ts';
import { runTestCli } from './cli-helper.ts';

let daemon: Daemon;
let state: DaemonState;
let workspace: string;
const browsed: string[] = [];

before(async () => {
  workspace = tempDir('open-artifacts-local-auth-ws-');
  const shellDir = tempDir('open-artifacts-local-auth-shell-');
  const homeDir = tempDir('open-artifacts-local-auth-home-');
  writeFileSync(join(shellDir, 'index.html'), '<!doctype html><title>Shell</title>');
  mkdirSync(join(homeDir, 'library'), { recursive: true });
  writeFileSync(join(homeDir, 'library', 'index.html'), '<!doctype html><title>Library</title>');
  mkdirSync(join(homeDir, 'assets'), { recursive: true });
  writeFileSync(join(homeDir, 'assets', 'app.js'), 'export {};');
  daemon = await startDaemon({
    port: 0,
    quiet: true,
    shellDir,
    homeDir,
    builtinTypesDir: null,
    browse: (url) => (browsed.push(url), true),
  });
  state = (await readDaemon())!;
});

after(async () => {
  await daemon.close();
});

test('daemon.json carries distinct owner token and agentToken; CLI daemon status hides both', async () => {
  assert.ok(state.token.length >= 24);
  assert.ok(state.agentToken && state.agentToken.length >= 24);
  assert.notEqual(state.token, state.agentToken);
  const status = await runTestCli(['daemon', 'status'], { cwd: workspace });
  assert.equal(status.code, 0, status.stderr);
  assert.ok(!status.stdout.includes(state.token), 'daemon status never prints owner token');
  assert.ok(!status.stdout.includes(state.agentToken!), 'daemon status never prints agentToken');
});

test('unauthenticated loopback requests cannot read pages/API or spoof browser writes with Origin', async () => {
  const root = join(workspace, 'art-1');
  mkdirSync(root, { recursive: true });
  const record = daemon.store.create({
    root,
    type: 'page',
    owner: { harness: 'hermes', session: 'sess-1', workspace },
    title: 'Private Note',
  });

  // Unauthenticated HTML pages (canonical and static SPA entry paths) return 401 unlock page with strict CSP and no cookie
  for (const path of [
    '/',
    `/a/${record.id}`,
    '/_open-artifacts/home/library',
    '/_open-artifacts/home/library/',
    '/_open-artifacts/home/library/index.html',
    '/_open-artifacts/shell/index.html',
  ]) {
    const res = await fetch(`${state.url}${path}`);
    assert.equal(res.status, 401, path);
    assert.equal(res.headers.get('set-cookie'), null, `${path} must not mint a cookie unauthenticated`);
    assert.match(res.headers.get('content-security-policy') ?? '', /default-src 'none'/);
    const html = await res.text();
    assert.ok(!html.includes('Private Note'), `${path} must not leak artifact titles`);
    assert.ok(html.includes('open-artifacts daemon code'));
  }
  // Static non-HTML assets remain servable
  assert.equal((await fetch(`${state.url}/_open-artifacts/home/assets/app.js`)).status, 200);

  // Unauthenticated API reads are refused
  const listRes = await fetch(`${state.url}/api/open-artifacts.${R.artifacts}`);
  assert.equal(listRes.status, 403);

  // Forged loopback Origin + JSON POST (no cookie, no bearer token) is refused on all write routes
  for (const [route, body] of [
    [R.ask, { id: record.id, text: 'forged owner ask' }],
    [R.setAgentAccess, { value: 'full' }],
    [R.configSet, { key: 'agentAccess', value: 'full' }],
    [R.create, { type: 'page', title: 'Forged' }],
  ] as const) {
    const forged = await fetch(`${state.url}/api/open-artifacts.${route}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: state.url },
      body: JSON.stringify(body),
    });
    assert.equal(forged.status, 403, `forged POST ${route} must be refused`);
  }
});

test('agentToken cannot impersonate owner even when X-Open-Artifacts-Agent is omitted', async () => {
  const root = join(workspace, 'art-agent');
  mkdirSync(root, { recursive: true });
  const record = daemon.store.create({
    root,
    type: 'page',
    owner: { harness: 'hermes', session: 'sess-agent', workspace },
    title: 'Agent Test',
  });
  const agentHeaders = {
    'content-type': 'application/json',
    authorization: `Bearer ${state.agentToken}`,
  };

  // Agent token CAN call allowed read routes & owner.access status
  const listRes = await fetch(`${state.url}/api/open-artifacts.${R.artifacts}`, {
    headers: { authorization: `Bearer ${state.agentToken}` },
  });
  assert.equal(listRes.status, 200);

  const statusRes = await fetch(`${state.url}/api/open-artifacts.owner.access`, {
    method: 'POST',
    headers: agentHeaders,
    body: JSON.stringify({ action: 'status' }),
  });
  assert.equal(statusRes.status, 200);

  // Agent token is REFUSED on owner-only and person-only actions even without X-Open-Artifacts-Agent
  for (const [route, body] of [
    [R.ask, { id: record.id, text: 'agent impersonating owner' }],
    [R.setAgentAccess, { value: 'full' }],
    [R.configSet, { key: 'agentAccess', value: 'full' }],
    [R.runtimeUpdate, {}],
    ['local.ticket', { next: '/' }],
    ['local.code', {}],
    ['owner.access', { action: 'code' }],
    [R.assign, { id: record.id, harness: 'hermes', session: 'sess-agent' }],
  ] as const) {
    const res = await fetch(`${state.url}/api/open-artifacts.${route}`, {
      method: 'POST',
      headers: agentHeaders,
      body: JSON.stringify(body),
    });
    assert.equal(res.status, 403, `agentToken POST ${route} must be refused`);
  }
});

test('single-use ticket mints HttpOnly SameSite=Strict cookie, strips open redirects, and rejects replay', async () => {
  const root = join(workspace, 'art-ticket');
  mkdirSync(root, { recursive: true });
  const record = daemon.store.create({
    root,
    type: 'page',
    owner: { harness: 'hermes', session: 'sess-ticket', workspace },
    title: 'Ticket Artifact',
  });

  // Mint ticket using owner token; the ticket (the secret) rides the URL fragment, never the query string
  const mintRes = await fetch(`${state.url}/api/open-artifacts.local.ticket`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${state.token}` },
    body: JSON.stringify({ next: `/a/${record.id}` }),
  });
  assert.equal(mintRes.status, 200);
  const minted = (await mintRes.json()) as { ticket: string; url: string; path: string };
  assert.ok(minted.url.startsWith(`${state.url}${LOCAL_AUTH_REDEEM_PATH}?next=`), minted.url);
  assert.match(minted.url, /#ticket=[A-Za-z0-9_-]+$/);
  assert.ok(!minted.url.includes('?ticket='), 'the ticket must never appear in the query string');

  // The redeem page (GET) is the auto-submit page (200), never a server-side redirect; the fragment is not sent here
  const redeemPage = await fetch(minted.url, { redirect: 'manual' });
  assert.equal(redeemPage.status, 200);
  assert.match(redeemPage.headers.get('content-security-policy') ?? '', /script-src 'unsafe-inline'/);

  // Redeem the ticket by posting it (with a malicious open-redirect override attempted via next=//evil.example -> /)
  const redeemRes = await fetch(`${state.url}${LOCAL_AUTH_PATH}`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: state.url, 'sec-fetch-site': 'same-origin' },
    body: new URLSearchParams({ ticket: minted.ticket, next: '//evil.example' }).toString(),
    redirect: 'manual',
  });
  assert.equal(redeemRes.status, 303);
  assert.equal(redeemRes.headers.get('location'), '/', 'open-redirect target sanitized to /');
  const setCookie = redeemRes.headers.get('set-cookie') ?? '';
  assert.ok(setCookie.startsWith(`${LOCAL_SESSION_COOKIE}=`), setCookie);
  assert.match(setCookie, /HttpOnly/i);
  assert.match(setCookie, /SameSite=Strict/i);
  assert.match(setCookie, /Path=\//i);
  const cookiePair = setCookie.split(';')[0]!;

  // Replay of the same ticket is rejected (single-use)
  const replay = await fetch(`${state.url}${LOCAL_AUTH_PATH}`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: state.url, 'sec-fetch-site': 'same-origin' },
    body: new URLSearchParams({ ticket: minted.ticket, next: '/' }).toString(),
    redirect: 'manual',
  });
  assert.equal(replay.status, 401);

  // Cookie unlocks GET /a/<id> and same-origin JSON writes
  const pageRes = await fetch(`${state.url}/a/${record.id}`, { headers: { cookie: cookiePair } });
  assert.equal(pageRes.status, 200);
  const askRes = await fetch(`${state.url}/api/open-artifacts.${R.ask}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: state.url, cookie: cookiePair },
    body: JSON.stringify({ id: record.id, text: 'real owner ask' }),
  });
  assert.equal(askRes.status, 200);

  // Even with valid cookie, cross-site Origin or Sec-Fetch-Site: cross-site is refused
  const badOrigin = await fetch(`${state.url}/api/open-artifacts.${R.ask}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: 'https://evil.example', cookie: cookiePair },
    body: JSON.stringify({ id: record.id, text: 'cross-origin' }),
  });
  assert.equal(badOrigin.status, 403);

  const crossSite = await fetch(`${state.url}/api/open-artifacts.${R.ask}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: state.url, 'sec-fetch-site': 'cross-site', cookie: cookiePair },
    body: JSON.stringify({ id: record.id, text: 'cross-site' }),
  });
  assert.equal(crossSite.status, 403);
});

test('one-time sign-in code unlocks browser and cancels after 5 wrong tries', async () => {
  // Mint a code via CLI `daemon code`
  const cli = await runTestCli(['daemon', 'code', '--json'], { cwd: workspace });
  assert.equal(cli.code, 0, cli.stderr);
  const { code } = JSON.parse(cli.stdout) as { code: string };
  assert.match(code, /^[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}$/);

  // Agent session cannot run `daemon code`
  const agentCli = await runTestCli(['daemon', 'code'], { cwd: workspace, env: { HERMES_AGENT: '1' } });
  assert.equal(agentCli.code, 1);

  // 4 wrong tries still leave the 5th try rejected and cancel the code
  for (let i = 0; i < 5; i++) {
    const bad = await fetch(`${state.url}${LOCAL_AUTH_PATH}`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', origin: state.url },
      body: new URLSearchParams({ code: 'AAAA-BBBB-CCCC', next: '/' }).toString(),
      redirect: 'manual',
    });
    assert.equal(bad.status, 401);
  }
  // Now even the real code is cancelled
  const cancelled = await fetch(`${state.url}${LOCAL_AUTH_PATH}`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: state.url },
    body: new URLSearchParams({ code, next: '/' }).toString(),
    redirect: 'manual',
  });
  assert.equal(cancelled.status, 401);

  // Issue a fresh code and verify headerless / Sec-Fetch-Site: none / cross-origin POSTs are refused (403) without burning it
  const freshRes = await fetch(`${state.url}/api/open-artifacts.local.code`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${state.token}` },
    body: '{}',
  });
  const fresh = (await freshRes.json()) as { code: string };
  for (const headers of [
    { 'content-type': 'application/x-www-form-urlencoded' },
    { 'content-type': 'application/x-www-form-urlencoded', 'sec-fetch-site': 'none' },
    { 'content-type': 'application/x-www-form-urlencoded', origin: 'https://evil.example', 'sec-fetch-site': 'cross-site' },
    { 'content-type': 'application/x-www-form-urlencoded', origin: state.url, 'sec-fetch-site': 'cross-site' },
  ] as Array<Record<string, string>>) {
    const refused = await fetch(`${state.url}${LOCAL_AUTH_PATH}`, {
      method: 'POST',
      headers,
      body: new URLSearchParams({ code: 'AAAA-BBBB-CCCC', next: '/' }).toString(),
      redirect: 'manual',
    });
    assert.equal(refused.status, 403, `POST ${LOCAL_AUTH_PATH} must refuse ${JSON.stringify(headers)}`);
  }
  const ok = await fetch(`${state.url}${LOCAL_AUTH_PATH}`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: state.url, 'sec-fetch-site': 'same-origin' },
    body: new URLSearchParams({ code: fresh.code.toLowerCase().replace(/-/g, ' '), next: '/' }).toString(),
    redirect: 'manual',
  });
  assert.equal(ok.status, 303);
  assert.equal(ok.headers.get('location'), '/');
  assert.ok((ok.headers.get('set-cookie') ?? '').startsWith(`${LOCAL_SESSION_COOKIE}=`));
});

test('named frame and type-server routes refuse cross-origin web requests and protect static /_root/ files', async () => {
  const sendNamed = (host: string, path: string, headers: Record<string, string> = {}): Promise<{ status: number; headers: IncomingHttpHeaders; body: string }> =>
    new Promise((done, fail) => {
      const req = httpRequest(`${state.url}${path}`, { headers: { Host: host, ...headers } }, (res) => {
        let body = '';
        res.on('data', (chunk) => (body += chunk));
        res.on('end', () => done({ status: res.statusCode ?? 0, headers: res.headers, body }));
      });
      req.on('error', fail);
      req.end();
    });

  // Register a static type in OPEN_ARTIFACTS_USER_TYPES (just like shell-boot.test.ts)
  const staticTypeDir = join(process.env.OPEN_ARTIFACTS_USER_TYPES!, 'local-auth-note');
  mkdirSync(staticTypeDir, { recursive: true });
  writeFileSync(join(staticTypeDir, 'index.html'), '<!doctype html><p>static type</p>');
  const ws2 = tempDir('open-artifacts-local-auth-static-ws-');
  const root = join(ws2, 'my-note');
  mkdirSync(root, { recursive: true });
  writeFileSync(join(root, 'secret.txt'), 'artifact-body');

  const d2 = await startDaemon({ port: 0, quiet: true, builtinTypesDir: null });
  try {
    const record = d2.store.create({ type: 'local-auth-note', title: 'My Note', root });
    const bareHost = `${record.id}.frame.localhost:${d2.port}`;
    const wrongKeyHost = `${record.id}--0000000000000000.frame.localhost:${d2.port}`;
    const frameHost = new URL(d2.frameOrigin(record.id)).host;
    assert.match(frameHost, new RegExp(`^${record.id}--[0-9a-f]{16}\\.frame\\.localhost:${d2.port}$`));
    const sendOnD2 = (host: string, path: string, headers: Record<string, string> = {}): Promise<{ status: number; headers: IncomingHttpHeaders; body: string }> =>
      new Promise((done, fail) => {
        const req = httpRequest(`${d2.origin}${path}`, { headers: { Host: host, ...headers } }, (res) => {
          let body = '';
          res.on('data', (chunk) => (body += chunk));
          res.on('end', () => done({ status: res.statusCode ?? 0, headers: res.headers, body }));
        });
        req.on('error', fail);
        req.end();
      });

    // Unauthenticated local process (no cookie, no token, no headers) cannot read bare or wrong-key frame/type hosts
    for (const badHost of [bareHost, wrongKeyHost]) {
      const noHeaders = await sendOnD2(badHost, '/_root/secret.txt');
      assert.equal(noHeaders.status, 401, `bare/wrong-key host ${badHost} must return 401`);
      assert.ok(!noHeaders.body.includes('artifact-body'));
      const rootPage = await sendOnD2(badHost, '/');
      assert.equal(rootPage.status, 401);
    }
    const bareType = await sendNamed(`slides.type.localhost:${daemon.port}`, '/');
    assert.equal(bareType.status, 401);
    const wrongKeyType = await sendNamed(`slides--0000000000000000.type.localhost:${daemon.port}`, '/');
    assert.equal(wrongKeyType.status, 401);

    // Cross-origin web requests to *.frame.localhost or *.type.localhost are refused (403)
    const crossOriginFrame = await sendOnD2(frameHost, '/_root/secret.txt', { Origin: 'https://evil.example' });
    assert.equal(crossOriginFrame.status, 403);
    assert.ok(!crossOriginFrame.body.includes('artifact-body'));

    const crossOriginType = await sendNamed(`slides.type.localhost:${daemon.port}`, '/', { Origin: 'https://evil.example' });
    assert.equal(crossOriginType.status, 403);

    // Cross-site subresource fetch of static /_root/ is refused (403) even with the capability host
    const crossSiteRoot = await sendOnD2(frameHost, '/_root/secret.txt', { 'Sec-Fetch-Site': 'cross-site' });
    assert.equal(crossSiteRoot.status, 403);
    assert.ok(!crossSiteRoot.body.includes('artifact-body'));

    // Same-origin iframe fetch of /_root/ on the capability host works and carries Cross-Origin-Resource-Policy: same-origin
    const sameOriginRoot = await sendOnD2(frameHost, '/_root/secret.txt', { 'Sec-Fetch-Site': 'same-origin' });
    assert.equal(sameOriginRoot.status, 200);
    assert.equal(sameOriginRoot.body, 'artifact-body');
    assert.equal(sameOriginRoot.headers['cross-origin-resource-policy'], 'same-origin');

    // Outer iframe navigation from 127.0.0.1 Shell (Sec-Fetch-Site: cross-site on /) still loads with capability host
    const iframeNav = await sendOnD2(frameHost, '/', { 'Sec-Fetch-Site': 'cross-site', 'Sec-Fetch-Dest': 'iframe' });
    assert.equal(iframeNav.status, 200);
  } finally {
    await d2.close();
  }
});
