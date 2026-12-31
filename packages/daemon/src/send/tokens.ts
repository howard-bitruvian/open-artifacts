/**
 * `send-tokens.json`: the sign-ins of the send targets that have one, by the target's name. Mode 0600, apart from
 * `send.json` since the daemon rewrites it. When a {@link KeyKeeper} is attached and `keyStorage === 'system'`, the
 * `accessToken` and `refreshToken` strings are kept in the OS key store (`secret-store.ts`) and replaced on disk with
 * `oskey:` / `dpapi:` references, falling back to mode-0600 JSON when `keyStorage === 'file'` or the key store is
 * unavailable. A refresh token may work only once (Feishu's does): a target is refreshed by one call at a time,
 * whatever asks, and the new tokens are persisted before anything uses them.
 */

import { isKeyReference } from '@openartifactsai/protocol';
import type { KeyFile, KeyKeeper } from '../key-keeper.ts';
import { files, readJson, writeJson } from '../paths.ts';
import { personStep } from '../person-step.ts';
import { SendFailure, type SendTokens } from './provider.ts';

/** A token this close to its end is renewed first, ms. */
const EARLY_MS = 60_000;

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);
const optionalNumber = (value: unknown): boolean => value === undefined || typeof value === 'number';
const optionalText = (value: unknown): boolean => value === undefined || typeof value === 'string';
const isTokens = (value: unknown): value is SendTokens =>
  isRecord(value) && typeof value.accessToken === 'string' && typeof value.expiresAt === 'number' && optionalText(value.refreshToken) && optionalNumber(value.refreshExpiresAt) && optionalText(value.account);

export const signInNeeded = (label: string, again = false): SendFailure =>
  new SendFailure('needs_sign_in', again ? `The sign-in of ${label} has ended.` : `${label} is not signed in.`, {
    fix: personStep('settings', `sign in${again ? ' again' : ''} on this computer`, `The person signs in${again ? ' again' : ''} on this computer: Settings → Send targets on the home page, or open-artifacts send targets signin <name>.`),
  });

export const signInStoreUnavailable = (label: string): SendFailure =>
  new SendFailure('needs_sign_in', `The sign-in of ${label} could not be read from this computer's key store.`, {
    fix: personStep(
      'settings',
      'unlock the key store or sign in again on this computer',
      `Unlock this computer's key store and try again, or sign in again on this computer: Settings → Send targets on the home page, or open-artifacts send targets signin <name>.`,
    ),
  });

export interface SendTokenStoreOptions {
  file?: string;
  now?: () => number;
  /** Optional key keeper routing OAuth tokens through the OS secret store when `keyStorage === 'system'`. */
  keys?: KeyKeeper;
  /** Told every token as soon as it is known, so that none is ever said. */
  secret?: (token: string) => void;
}

/** What a caller asks {@link SendTokenStore.token} with. */
export interface TokenRequest {
  label: string;
  /** The token the service just refused: another one is wanted. */
  refused?: string;
  /** Asks the service for new tokens. It has a time limit of its own, and no cancel: its answer must not be lost. */
  refresh(tokens: SendTokens): Promise<SendTokens>;
}

export class SendTokenStore {
  readonly #file: () => string;
  readonly #now: () => number;
  readonly #keys: KeyKeeper | undefined;
  readonly #secret: (token: string) => void;
  /** The refresh under way, by target. */
  readonly #refreshing = new Map<string, Promise<SendTokens>>();
  /** Tokens a full or read-only disk did not take: written before they are used, with the next call. */
  readonly #unsaved = new Map<string, SendTokens>();
  /** Per-target generation counter so a concurrent `drop` or new `set` always wins over an in-flight persist/refresh. */
  readonly #generation = new Map<string, number>();

  constructor(options: SendTokenStoreOptions = {}) {
    this.#file = () => options.file ?? files.sendTokens();
    this.#now = options.now ?? Date.now;
    this.#keys = options.keys;
    this.#secret = options.secret ?? (() => undefined);
    for (const tokens of Object.values(this.#read())) this.#learn(tokens);
  }

  #keyFile(): KeyFile {
    return { path: this.#file(), kind: 'sendTokens' };
  }

  #gen(name: string): number {
    return this.#generation.get(name) ?? 0;
  }

  #bump(name: string): number {
    const next = this.#gen(name) + 1;
    this.#generation.set(name, next);
    return next;
  }

  #learn(tokens: SendTokens): void {
    if (!isKeyReference(tokens.accessToken)) this.#secret(tokens.accessToken);
    if (tokens.refreshToken && !isKeyReference(tokens.refreshToken)) this.#secret(tokens.refreshToken);
  }

  #readRaw(): Record<string, SendTokens> {
    const read = readJson<unknown>(this.#file(), null);
    const targets = isRecord(read) && isRecord(read.targets) ? read.targets : {};
    return Object.fromEntries(Object.entries(targets).filter((entry): entry is [string, SendTokens] => isTokens(entry[1])));
  }

  #reveal(tokens: SendTokens): SendTokens {
    if (!this.#keys) return tokens;
    return {
      ...tokens,
      accessToken: this.#keys.reveal(tokens.accessToken),
      ...(tokens.refreshToken !== undefined ? { refreshToken: this.#keys.reveal(tokens.refreshToken) } : {}),
    };
  }

  #read(): Record<string, SendTokens> {
    return Object.fromEntries(Object.entries(this.#readRaw()).map(([name, tokens]) => [name, this.#reveal(tokens)]));
  }

  #writeSync(name: string, tokens: SendTokens | null): void {
    const rest = Object.entries(this.#readRaw()).filter(([other]) => other !== name);
    writeJson(this.#file(), { targets: Object.fromEntries(tokens ? [...rest, [name, tokens]] : rest) }, 0o600);
  }

  async #persist(name: string, tokens: SendTokens | null, expectedGen?: number): Promise<void> {
    if (!this.#keys) {
      if (expectedGen !== undefined && this.#gen(name) !== expectedGen) return;
      this.#writeSync(name, tokens);
      return;
    }
    await this.#keys.change(this.#keyFile(), () => {
      const current = this.#readRaw();
      if (expectedGen !== undefined && this.#gen(name) !== expectedGen) {
        return { value: { targets: current }, answer: false };
      }
      const rest = Object.entries(current).filter(([other]) => other !== name);
      return { value: { targets: Object.fromEntries(tokens ? [...rest, [name, tokens]] : rest) }, answer: true };
    });
  }

  /** Loads any key-store-backed OAuth tokens for `name` (or all targets when omitted) into memory and the scrubber. */
  async load(name?: string): Promise<void> {
    if (!this.#keys) return;
    const raw = this.#readRaw();
    const entries = name !== undefined ? (raw[name] ? [[name, raw[name]] as const] : []) : Object.entries(raw);
    const refs: string[] = [];
    for (const [, tokens] of entries) {
      if (isKeyReference(tokens.accessToken)) refs.push(tokens.accessToken);
      if (tokens.refreshToken && isKeyReference(tokens.refreshToken)) refs.push(tokens.refreshToken);
    }
    if (refs.length) await this.#keys.load(refs);
    for (const [, tokens] of entries) this.#learn(this.#reveal(tokens));
  }

  get(name: string): SendTokens | undefined {
    const unsaved = this.#unsaved.get(name);
    if (unsaved) return unsaved;
    const raw = new Map(Object.entries(this.#readRaw())).get(name);
    return raw ? this.#reveal(raw) : undefined;
  }

  /** The tokens of a new sign-in. Writes synchronously when no KeyKeeper is attached; seals via KeyKeeper otherwise. */
  async set(name: string, tokens: SendTokens): Promise<void> {
    const gen = this.#bump(name);
    this.#learn(tokens);
    this.#unsaved.delete(name);
    if (!this.#keys) {
      this.#writeSync(name, tokens);
      return;
    }
    await this.#persist(name, tokens, gen);
  }

  /** Forgets a target's sign-in; returns the tokens it had (revealed when loaded), and sweeps removed key-store items. */
  drop(name: string): SendTokens | undefined {
    this.#bump(name);
    const had = this.get(name);
    this.#unsaved.delete(name);
    if (had) {
      this.#writeSync(name, null);
      this.#keys?.sweep();
    }
    return had;
  }

  state(name: string): { state: 'out' | 'in' | 'expired'; account?: string } {
    const tokens = this.get(name);
    if (!tokens) return { state: 'out' };
    return { state: this.#fresh(tokens) || this.#renewable(tokens) ? 'in' : 'expired', ...(tokens.account ? { account: tokens.account } : {}) };
  }

  #fresh(tokens: SendTokens): boolean {
    return tokens.expiresAt - EARLY_MS > this.#now();
  }

  #renewable(tokens: SendTokens): boolean {
    return !!tokens.refreshToken && (tokens.refreshExpiresAt === undefined || tokens.refreshExpiresAt > this.#now());
  }

  /** A token of the target that is good now, and not the one the service just refused. Never returns an unresolved key reference. */
  async token(name: string, request: TokenRequest): Promise<string> {
    // Twice at most: the sign-in may be another one by the time a refresh answers.
    for (let round = 0; round < 3; round++) {
      await this.load(name);
      const tokens = this.get(name);
      if (!tokens) throw signInNeeded(request.label);
      const accessUnreadable = isKeyReference(tokens.accessToken);
      const refreshUnreadable = !!tokens.refreshToken && isKeyReference(tokens.refreshToken);
      if (this.#fresh(tokens) && !accessUnreadable && tokens.accessToken !== request.refused && !this.#unsaved.has(name)) {
        return tokens.accessToken;
      }
      if (accessUnreadable && (!this.#renewable(tokens) || refreshUnreadable)) {
        throw signInStoreUnavailable(request.label);
      }
      const running = this.#refreshing.get(name) ?? this.#start(name, tokens, request);
      const renewed = await running;
      // Dropped, or signed in anew, while it was asked for: what it answered is of no use.
      const latest = this.get(name);
      if (latest && !isKeyReference(latest.accessToken) && latest.accessToken === renewed.accessToken) return renewed.accessToken;
    }
    throw signInNeeded(request.label, true);
  }

  #start(name: string, tokens: SendTokens, request: TokenRequest): Promise<SendTokens> {
    const running = this.#refresh(name, tokens, request).finally(() => this.#refreshing.delete(name));
    this.#refreshing.set(name, running);
    return running;
  }

  async #refresh(name: string, tokens: SendTokens, request: TokenRequest): Promise<SendTokens> {
    const startGen = this.#gen(name);
    let renewed = this.#unsaved.get(name);
    if (!renewed || renewed.accessToken === request.refused || !this.#fresh(renewed)) {
      if (!this.#renewable(tokens)) throw signInNeeded(request.label, true);
      if (tokens.refreshToken && isKeyReference(tokens.refreshToken)) throw signInStoreUnavailable(request.label);
      try {
        const answer = await request.refresh(tokens);
        // A service that keeps the refresh token (Google) answers none, and rarely says whose it is again.
        renewed = {
          ...answer,
          ...(answer.refreshToken ? {} : { refreshToken: tokens.refreshToken!, ...(tokens.refreshExpiresAt !== undefined ? { refreshExpiresAt: tokens.refreshExpiresAt } : {}) }),
          ...(answer.account ?? tokens.account ? { account: answer.account ?? tokens.account! } : {}),
        };
      } catch (error) {
        // Refused for good: the sign-in shows as ended, with whose it was. Anything else may pass.
        if (error instanceof SendFailure && error.code === 'needs_sign_in' && this.#gen(name) === startGen && this.get(name)?.accessToken === tokens.accessToken) {
          await this.#persist(name, { accessToken: tokens.accessToken, expiresAt: 0, ...(tokens.account ? { account: tokens.account } : {}) }, startGen);
        }
        throw error;
      }
      this.#learn(renewed);
    }
    if (this.#gen(name) !== startGen || this.get(name)?.accessToken !== tokens.accessToken) return renewed;
    // Persisted first: a refresh token that works once is lost with the process otherwise.
    this.#unsaved.set(name, renewed);
    await this.#persist(name, renewed, startGen);
    if (this.#gen(name) === startGen) this.#unsaved.delete(name);
    return renewed;
  }
}
