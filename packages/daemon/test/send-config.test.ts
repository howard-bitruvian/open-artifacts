/**
 * What the send service keeps: `send.json` (targets, their secrets shown by their last characters only and dropped when
 * they would go somewhere else), `send-tokens.json` (one refresh at a time, on disk before it is used) and the records
 * of what was sent where.
 */

import { tempDir } from './helpers.ts';
import assert from 'node:assert/strict';
import { chmodSync, existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { isKeyReference, type KeyStorage, type SendRecord, type SendTargetConfig } from '@openartifactsai/protocol';
import { KeyKeeper, typedKeys } from '../src/key-keeper.ts';
import { applySendSet, readSend, sendBindingOf, sendSecretsOf, sendSecretView, sendTargetView, writeSendTarget } from '../src/send/config.ts';
import { programInfo } from '../src/send/command.ts';
import { SendFailure, type SendTokens } from '../src/send/provider.ts';
import { SendRecords } from '../src/send/records.ts';
import { SendTokenStore } from '../src/send/tokens.ts';
import { memoryStore } from './key-store-fixture.ts';

const SECRET = 'app-secret-0123456789-TAIL';
const dir = tempDir('open-artifacts-send-config-');
let n = 0;
const file = (): string => join(dir, `send-${++n}.json`);
const code = (expected: string) => (error: unknown): boolean => (error as { code?: string }).code === expected;
const modeOf = (path: string): number => statSync(path).mode & 0o777;

const wechat = (over: Partial<SendTargetConfig> = {}): SendTargetConfig => ({ provider: 'wechat', settings: { appId: 'wx1' }, secrets: { appSecret: SECRET }, ...over });

test('a target is written with mode 0600 and read back; an entry this version cannot use stays in the file', () => {
  const path = file();
  writeFileSync(path, JSON.stringify({ targets: { later: { provider: 'something-new', settings: { a: 'b' } } } }));
  writeSendTarget('mp', wechat(), path);
  assert.deepEqual(readSend(path), { targets: { mp: wechat() } });
  assert.deepEqual(Object.keys(JSON.parse(readFileSync(path, 'utf8')).targets), ['later', 'mp']);
  if (process.platform !== 'win32') assert.equal(modeOf(path), 0o600);
  writeSendTarget('mp', null, path);
  assert.deepEqual(readSend(path), { targets: {} });
  assert.deepEqual(Object.keys(JSON.parse(readFileSync(path, 'utf8')).targets), ['later']);
});

test('a file that is not JSON is read as no targets and never written over', () => {
  const path = file();
  writeFileSync(path, '{"targets": {');
  assert.deepEqual(readSend(path), { targets: {} });
  assert.throws(() => writeSendTarget('mp', wechat(), path), code('conflict'));
  assert.equal(readFileSync(path, 'utf8'), '{"targets": {');
});

test('a change keeps the secret it leaves out, and drops it when it would go somewhere else', () => {
  const config = { targets: { mp: wechat(), blog: { command: ['node', 'a.mjs'], secrets: { key: SECRET } } } };
  const relabelled = applySendSet(config, { name: 'mp', target: { provider: 'wechat', label: 'Mine', settings: { appId: 'wx1' } } });
  assert.equal(relabelled.target.secrets?.appSecret, SECRET);
  assert.equal(applySendSet(config, { name: 'mp', target: wechat({ secrets: { appSecret: '  ' } }) }).target.secrets?.appSecret, SECRET, 'an empty box is one left out');
  // The default address said in full is the same place; a proxy is another one.
  assert.equal(applySendSet(config, { name: 'mp', target: { provider: 'wechat', settings: { appId: 'wx1', apiBase: 'https://api.weixin.qq.com' } } }).target.secrets?.appSecret, SECRET);
  for (const settings of [{ appId: 'wx2' }, { appId: 'wx1', apiBase: 'https://proxy.example' }] as Record<string, string>[]) {
    assert.equal(applySendSet(config, { name: 'mp', target: { provider: 'wechat', settings } }).target.secrets, undefined);
  }
  assert.equal(applySendSet(config, { name: 'mp', target: { provider: 'feishu', settings: { appId: 'wx1' } } }).target.secrets, undefined, 'another service');
  assert.equal(applySendSet(config, { name: 'blog', target: { command: ['node', 'a.mjs'], settings: { folder: 'x' } } }).target.secrets?.key, SECRET);
  assert.equal(applySendSet(config, { name: 'blog', target: { command: ['node', 'b.mjs'] } }).target.secrets, undefined, 'another program');
  assert.ok(!relabelled.said.includes(SECRET) && !relabelled.said.includes('TAIL'), relabelled.said);
});

test('letting agents send stays through a change of the same account or program, and goes with another one', () => {
  const google: SendTargetConfig = { provider: 'google', settings: { clientId: 'a' }, secrets: { clientSecret: SECRET } };
  const blog: SendTargetConfig = { command: ['node', 'a.mjs'] };
  const config = { targets: { g: { ...google, agentMaySend: true }, blog: { ...blog, agentMaySend: true }, off: google } };
  const kept = applySendSet(config, { name: 'g', target: { ...google, label: 'Mine' } });
  assert.equal(kept.target.agentMaySend, true);
  assert.doesNotMatch(kept.said, /agents/);
  assert.equal(applySendSet(config, { name: 'blog', target: { ...blog, settings: { folder: 'x' } } }).target.agentMaySend, true);
  for (const [name, target] of [['g', { ...google, settings: { clientId: 'b' } }], ['g', { provider: 'feishu', settings: { appId: 'a' } }], ['blog', { command: ['node', 'b.mjs'] }]] as const) {
    const moved = applySendSet(config, { name, target: target as SendTargetConfig });
    assert.equal('agentMaySend' in moved.target, false, JSON.stringify(target));
    assert.match(moved.said, /agents may no longer send there/);
  }
  // A change of a target says nothing of it: that is a request of its own.
  assert.equal('agentMaySend' in applySendSet(config, { name: 'off', target: { ...google, agentMaySend: true } }).target, false);
  assert.equal('agentMaySend' in applySendSet(config, { name: 'new', target: { ...google, agentMaySend: true } }).target, false);
});

test('the host a test found files to go to stays with the same site and token, and comes from no request', () => {
  const site: SendTargetConfig = { provider: 'micropub', settings: { endpoint: 'https://example.com/micropub' }, secrets: { token: SECRET } };
  const config = { targets: { blog: { ...site, mediaHost: 'files.example.com' }, plain: site } };
  const change = (name: string, target: SendTargetConfig): SendTargetConfig => applySendSet(config, { name, target }).target;
  assert.equal(change('blog', { ...site, label: 'Mine', mediaHost: 'evil.example' }).mediaHost, 'files.example.com');
  assert.equal('mediaHost' in change('blog', { ...site, settings: { endpoint: 'https://example.org/micropub' } }), false);
  assert.equal(change('blog', { ...site, settings: { endpoint: 'https://example.org/micropub' }, secrets: {} }).secrets, undefined, 'nor does the token go to another address');
  for (const name of ['plain', 'new']) assert.equal('mediaHost' in change(name, { ...site, mediaHost: 'evil.example' }), false);
});

test('a target that cannot be is refused, by name or by what it lacks', () => {
  const config = { targets: { mp: wechat() } };
  assert.throws(() => applySendSet(config, { name: 'mp', target: wechat(), add: true }), code('conflict'));
  assert.throws(() => applySendSet(config, { name: '../mp', target: wechat() }), code('invalid_argument'));
  assert.throws(() => applySendSet(config, { name: 'new', target: { provider: 'wechat', secrets: { appSecret: SECRET } } }), code('invalid_argument'), 'no AppID');
  assert.throws(() => applySendSet(config, { name: 'new', target: { provider: 'wechat', command: ['x'] } }), code('invalid_argument'));
  assert.throws(() => applySendSet(config, { name: 'new', target: { command: ['x'], secrets: { key: 'a\nb' } } }), code('invalid_argument'));
  // The names every object has are not targets.
  assert.equal(applySendSet({ targets: {} }, { name: 'constructor', target: wechat(), add: true }).before, undefined);
});

test('secrets are read from the environment where they name a variable; views carry four characters or the name', () => {
  assert.deepEqual(sendSecretsOf(wechat({ secrets: { appSecret: '${MP_SECRET}' } }), { MP_SECRET: SECRET }), { secrets: { appSecret: SECRET } });
  assert.match(sendSecretsOf(wechat({ secrets: { appSecret: '${MP_SECRET}' } }), {}).missing!, /MP_SECRET is not set/);
  assert.match(sendSecretsOf(wechat({ secrets: {} }), {}).missing!, /AppSecret is missing/);
  assert.equal(sendSecretsOf({ command: ['x'] }, {}).missing, undefined, 'a program needs no key');
  assert.deepEqual(sendSecretView(SECRET), { hint: 'TAIL' });
  assert.deepEqual(sendSecretView('elevenchars'), {}, 'too short to show any of it');
  assert.deepEqual(sendSecretView('${MP_SECRET}', {}), { env: { name: 'MP_SECRET', set: false } });
  const view = sendTargetView('blog', { command: ['node', 'a.mjs'], secrets: { key: SECRET } }, programInfo('blog', { command: ['node', 'a.mjs'] }, null), {});
  assert.ok(!JSON.stringify(view).includes(SECRET));
  assert.deepEqual([view.format, view.update, view.leaves, view.ready, view.secrets], ['markdown', 'none', 'document', true, { key: { hint: 'TAIL' } }]);
});

test('what a sign-in was made with: the settings that bind it and its secrets, not its label or folder', () => {
  const google = (over: Partial<SendTargetConfig> = {}): SendTargetConfig => ({ provider: 'feishu', settings: { appId: 'c' }, secrets: { appSecret: SECRET }, ...over });
  assert.equal(sendBindingOf(google()), sendBindingOf(google({ label: 'Other', settings: { appId: 'c', region: 'feishu', folder: 'f' } })));
  assert.notEqual(sendBindingOf(google()), sendBindingOf(google({ settings: { appId: 'c', region: 'lark' } })));
  assert.notEqual(sendBindingOf(google()), sendBindingOf(google({ secrets: { appSecret: 'another' } })));
});

// ---- tokens ---------------------------------------------------------------------------------------------------------

const tokens = (over: Partial<SendTokens> = {}): SendTokens => ({ accessToken: 'access-1', expiresAt: Date.now() + 3_600_000, refreshToken: 'refresh-1', account: 'someone@example.com', ...over });

test('a refresh is one call at a time, and its tokens are on disk before anyone gets one', async () => {
  const path = file();
  const learned: string[] = [];
  const store = new SendTokenStore({ file: path, secret: (token) => learned.push(token) });
  store.set('fs', tokens({ expiresAt: Date.now() - 1 }));
  if (process.platform !== 'win32') assert.equal(modeOf(path), 0o600);
  let calls = 0;
  const refresh = async (old: SendTokens): Promise<SendTokens> => {
    calls++;
    assert.equal(old.refreshToken, 'refresh-1');
    await new Promise((done) => setTimeout(done, 20));
    return { accessToken: 'access-2', expiresAt: Date.now() + 3_600_000, refreshToken: 'refresh-2' };
  };
  const got = await Promise.all(
    Array.from({ length: 5 }, async () => {
      const token = await store.token('fs', { label: 'Feishu', refresh });
      assert.equal(JSON.parse(readFileSync(path, 'utf8')).targets.fs.refreshToken, 'refresh-2', 'written first');
      return token;
    }),
  );
  assert.deepEqual([calls, new Set(got)], [1, new Set(['access-2'])]);
  assert.equal(store.get('fs')?.account, 'someone@example.com', 'whose it is stays known');
  assert.deepEqual(new Set(learned), new Set(['access-1', 'refresh-1', 'access-2', 'refresh-2']));
  // A refused token asks for another one; the call after it, with the token before, gets the one there is now.
  assert.equal(await store.token('fs', { label: 'Feishu', refused: 'access-1', refresh }), 'access-2');
  assert.equal(calls, 1);
});

test('a refresh that is refused ends the sign-in and says so; one that fails changes nothing', async () => {
  const store = new SendTokenStore({ file: file() });
  await assert.rejects(store.token('gd', { label: 'Google Docs', refresh: async () => tokens() }), code('needs_sign_in'));
  assert.deepEqual(store.state('gd'), { state: 'out' });
  store.set('gd', tokens({ expiresAt: 0 }));
  await assert.rejects(store.token('gd', { label: 'Google Docs', refresh: async () => { throw new SendFailure('upstream_error', 'No answer.'); } }), code('upstream_error'));
  assert.equal(store.state('gd').state, 'in', 'a token that can be renewed is a sign-in');
  await assert.rejects(store.token('gd', { label: 'Google Docs', refresh: async () => { throw new SendFailure('needs_sign_in', 'Revoked.'); } }), code('needs_sign_in'));
  assert.deepEqual(store.state('gd'), { state: 'expired', account: 'someone@example.com' });
  assert.equal(store.get('gd')?.refreshToken, undefined, 'a refresh token that is refused is not tried again');
});

test('a sign-out while a refresh runs wins: its answer is not kept', async () => {
  const path = file();
  const store = new SendTokenStore({ file: path });
  store.set('fs', tokens({ expiresAt: 0 }));
  let answer!: (value: SendTokens) => void;
  const asked = store.token('fs', { label: 'Feishu', refresh: () => new Promise((resolve) => { answer = resolve; }) });
  await new Promise((done) => setTimeout(done, 5));
  store.drop('fs');
  answer(tokens({ accessToken: 'late' }));
  await assert.rejects(asked, code('needs_sign_in'));
  assert.equal(store.get('fs'), undefined);
  assert.ok(!readFileSync(path, 'utf8').includes('late'));
});

test('tokens that could not be written are kept in memory and written before they are used', { skip: process.platform === 'win32' || process.getuid?.() === 0 ? 'needs a folder that cannot be written to' : false }, async () => {
  const home = join(dir, 'full');
  mkdirSync(home);
  const path = join(home, 'send-tokens.json');
  const store = new SendTokenStore({ file: path });
  store.set('fs', tokens({ expiresAt: 0 }));
  let calls = 0;
  const refresh = async (): Promise<SendTokens> => {
    calls++;
    chmodSync(home, 0o500);
    return tokens({ accessToken: 'access-2', refreshToken: 'refresh-2' });
  };
  await assert.rejects(store.token('fs', { label: 'Feishu', refresh }));
  chmodSync(home, 0o700);
  assert.equal(await store.token('fs', { label: 'Feishu', refresh }), 'access-2');
  assert.equal(calls, 1, 'the refresh token that works once was not used twice');
  assert.equal(JSON.parse(readFileSync(path, 'utf8')).targets.fs.refreshToken, 'refresh-2');
});

test('send tokens: sealed in OS key store when keyStorage === system, rotated and swept, revealed on restart', async () => {
  const path = file();
  const memory = memoryStore();
  let storage: KeyStorage = 'system';
  const makeKeeper = () => new KeyKeeper({ storage: () => storage, store: () => memory.store, files: () => [{ path, kind: 'sendTokens' }] });
  const keeper = makeKeeper();
  const learned: string[] = [];
  const store = new SendTokenStore({ file: path, keys: keeper, secret: (token) => learned.push(token) });

  await store.set('fs', tokens({ accessToken: 'oa-access-secret-1', refreshToken: 'oa-refresh-secret-1', expiresAt: Date.now() - 1 }));
  await keeper.idle();
  const disk1 = readFileSync(path, 'utf8');
  if (process.platform !== 'win32') assert.equal(modeOf(path), 0o600);
  assert.ok(!disk1.includes('oa-access-secret-1'), 'accessToken not stored in plaintext on disk');
  assert.ok(!disk1.includes('oa-refresh-secret-1'), 'refreshToken not stored in plaintext on disk');
  const raw1 = JSON.parse(disk1).targets.fs;
  assert.ok(isKeyReference(raw1.accessToken) && !raw1.accessToken.includes('#'), 'accessToken stored as bare oskey ref');
  assert.ok(isKeyReference(raw1.refreshToken) && !raw1.refreshToken.includes('#'), 'refreshToken stored as bare oskey ref');
  assert.equal(typedKeys({ path, kind: 'sendTokens' }), 0);
  assert.equal(memory.kept.size, 2);

  // Fresh process / daemon restart: loads from key store and refreshes once, sweeping old key-store items
  const keeper2 = makeKeeper();
  const learned2: string[] = [];
  const restarted = new SendTokenStore({ file: path, keys: keeper2, secret: (token) => learned2.push(token) });
  assert.deepEqual(restarted.state('fs'), { state: 'in', account: 'someone@example.com' });
  const fresh = await restarted.token('fs', {
    label: 'Feishu',
    refresh: async (old) => {
      assert.equal(old.accessToken, 'oa-access-secret-1');
      assert.equal(old.refreshToken, 'oa-refresh-secret-1');
      return { accessToken: 'oa-access-secret-2', refreshToken: 'oa-refresh-secret-2', expiresAt: Date.now() + 3_600_000 };
    },
  });
  await keeper2.idle();
  assert.equal(fresh, 'oa-access-secret-2');
  assert.ok(!readFileSync(path, 'utf8').includes('oa-access-secret-2'));
  assert.ok(!readFileSync(path, 'utf8').includes('oa-refresh-secret-2'));
  assert.equal(memory.kept.size, 2, 'old rotated tokens swept from key store');
  assert.ok(learned2.includes('oa-access-secret-1') && learned2.includes('oa-access-secret-2'));
  assert.ok(!learned2.some((s) => isKeyReference(s)), 'key references are never taught to the scrubber');

  // settle migrates system -> file and back to system cleanly
  storage = 'file';
  await keeper2.settle();
  await keeper2.idle();
  assert.equal(JSON.parse(readFileSync(path, 'utf8')).targets.fs.accessToken, 'oa-access-secret-2');
  assert.equal(memory.kept.size, 0, 'swept from key store after moving back to file');
  storage = 'system';
  await keeper2.settle();
  await keeper2.idle();
  assert.ok(!readFileSync(path, 'utf8').includes('oa-access-secret-2'));
  assert.equal(memory.kept.size, 2);

  // drop returns revealed tokens and sweeps them from the key store
  await restarted.load('fs');
  const dropped = restarted.drop('fs');
  await keeper2.idle();
  assert.equal(dropped?.accessToken, 'oa-access-secret-2');
  assert.equal(dropped?.refreshToken, 'oa-refresh-secret-2');
  assert.equal(memory.kept.size, 0, 'dropped sign-in swept from key store');
});

test('send tokens: falls back to 0600 JSON when keyStorage === file or key store is unavailable; never returns oskey ref', async () => {
  // 1. keyStorage === 'file' writes directly to mode-0600 JSON and never touches the store
  const filePath = file();
  const memory = memoryStore();
  const fileKeeper = new KeyKeeper({ storage: () => 'file', store: () => memory.store, files: () => [{ path: filePath, kind: 'sendTokens' }] });
  const fileStore = new SendTokenStore({ file: filePath, keys: fileKeeper });
  await fileStore.set('gd', tokens({ accessToken: 'file-access-1', refreshToken: 'file-refresh-1' }));
  assert.equal(memory.kept.size, 0);
  assert.equal(JSON.parse(readFileSync(filePath, 'utf8')).targets.gd.accessToken, 'file-access-1');

  // 2. keyStorage === 'system' with missing/locked store falls back to 0600 JSON without losing tokens
  const missingPath = file();
  const missingKeeper = new KeyKeeper({ storage: () => 'system', store: () => ({ missing: 'no key store on this machine' }), files: () => [{ path: missingPath, kind: 'sendTokens' }] });
  const fallbackStore = new SendTokenStore({ file: missingPath, keys: missingKeeper });
  await fallbackStore.set('fs', tokens({ accessToken: 'fallback-access-1', refreshToken: 'fallback-refresh-1' }));
  if (process.platform !== 'win32') assert.equal(modeOf(missingPath), 0o600);
  assert.equal(JSON.parse(readFileSync(missingPath, 'utf8')).targets.fs.accessToken, 'fallback-access-1');
  assert.equal(await fallbackStore.token('fs', { label: 'Feishu', refresh: async () => tokens() }), 'fallback-access-1');

  // 3. Sealed tokens whose key store later fails/locks NEVER leak an oskey reference from token()
  const lockedPath = file();
  const lockedMem = memoryStore();
  const writerKeeper = new KeyKeeper({ storage: () => 'system', store: () => lockedMem.store, files: () => [{ path: lockedPath, kind: 'sendTokens' }] });
  const writer = new SendTokenStore({ file: lockedPath, keys: writerKeeper });
  await writer.set('gd', tokens({ accessToken: 'sealed-access', refreshToken: 'sealed-refresh' }));
  await writerKeeper.idle();

  lockedMem.state.broken = 'get';
  const readerKeeper = new KeyKeeper({ storage: () => 'system', store: () => lockedMem.store, files: () => [{ path: lockedPath, kind: 'sendTokens' }] });
  const reader = new SendTokenStore({ file: lockedPath, keys: readerKeeper });
  await assert.rejects(
    reader.token('gd', {
      label: 'Google Docs',
      refresh: async () => {
        throw new Error('must not attempt refresh with unresolved oskey ref');
      },
    }),
    (err: unknown) => (err as { code?: string; message?: string }).code === 'needs_sign_in' && /key store/i.test(String((err as { message?: string }).message)),
  );
});

test('send tokens: concurrent drop during async keychain refresh wins cleanly and sweeps orphan keys', async () => {
  const path = file();
  const memory = memoryStore();
  const keeper = new KeyKeeper({ storage: () => 'system', store: () => memory.store, files: () => [{ path, kind: 'sendTokens' }] });
  const store = new SendTokenStore({ file: path, keys: keeper });
  await store.set('fs', tokens({ accessToken: 'old-a', refreshToken: 'old-r', expiresAt: 0 }));
  await keeper.idle();

  let resolveRefresh!: (value: SendTokens) => void;
  const inFlight = store.token('fs', {
    label: 'Feishu',
    refresh: () => new Promise((resolve) => { resolveRefresh = resolve; }),
  });
  await new Promise((done) => setTimeout(done, 10));
  store.drop('fs');
  resolveRefresh(tokens({ accessToken: 'late-a', refreshToken: 'late-r' }));
  await assert.rejects(inFlight, code('needs_sign_in'));
  await keeper.idle();
  assert.equal(store.get('fs'), undefined);
  assert.equal(memory.kept.size, 0, 'dropped target and stale refresh leave zero keys in store');
});

test('send tokens: KeyKeeper.settle() migrates pre-existing plaintext send-tokens.json into OS key store on startup', async () => {
  const file = join(dir, 'tokens-upgrade.json');
  // Simulate pre-upgrade plaintext send-tokens.json written before OS key store routing existed
  const legacy = new SendTokenStore({ file });
  legacy.set('feishu', tokens({ accessToken: 'legacy-plain-access-token', refreshToken: 'legacy-plain-refresh-token' }));
  assert.ok(readFileSync(file, 'utf8').includes('legacy-plain-access-token'), 'pre-upgrade file has plaintext token');

  const memory = memoryStore();
  const keeper = new KeyKeeper({
    storage: () => 'system',
    store: () => memory.store,
    files: () => [{ path: file, kind: 'sendTokens' }],
  });
  await keeper.settle();

  const migrated = readFileSync(file, 'utf8');
  assert.ok(!migrated.includes('legacy-plain-access-token'), 'plaintext accessToken migrated off disk');
  assert.ok(!migrated.includes('legacy-plain-refresh-token'), 'plaintext refreshToken migrated off disk');
  assert.match(migrated, /"accessToken":\s*"oskey:/);
  assert.match(migrated, /"refreshToken":\s*"oskey:/);

  const store = new SendTokenStore({ file, keys: keeper });
  assert.equal(await store.token('feishu', { label: 'Feishu', refresh: async () => { throw new Error('no refresh'); } }), 'legacy-plain-access-token');
});

// ---- records --------------------------------------------------------------------------------------------------------

test('records: one per target and part, gone with their target or their artifact', () => {
  const at = join(dir, 'records');
  const records = new SendRecords(at);
  const [a, b] = ['art_0123456789ab', 'art_ba9876543210'];
  const record = (to: string, id: string, tab?: string): SendRecord => ({ to, ...(tab ? { tab } : {}), remote: { id }, title: 'T', fields: {}, at: new Date().toISOString() });
  assert.deepEqual(records.list(a), []);
  records.put(a, record('mp', '1', 'tab1'));
  records.put(a, record('mp', '2', 'tab2'));
  records.put(a, record('mp', '3', 'tab1'));
  records.put(a, record('gd', '4'));
  records.put(b, record('mp', '5'));
  assert.equal(records.get(a, 'mp', 'tab1')?.remote.id, '3');
  assert.equal(records.get(a, 'mp', 'tab2')?.remote.id, '2');
  assert.equal(records.get(a, 'mp'), undefined, 'the whole was not sent there');
  if (process.platform !== 'win32') assert.equal(modeOf(join(at, `${a}.json`)), 0o600);
  records.forgetTarget('mp');
  assert.deepEqual(records.list(a).map((r) => r.to), ['gd']);
  assert.ok(!existsSync(join(at, `${b}.json`)), 'an empty file goes');
  records.put(b, record('gd', '6'));
  records.prune((id) => id === b);
  assert.deepEqual([records.list(a).length, records.list(b).length], [0, 1]);
  assert.throws(() => records.list('../send'));
});
