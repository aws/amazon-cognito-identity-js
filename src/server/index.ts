import { type StorageAdapter, type CognitoServerAuthConfig, type ClientSecretProvider } from '../types';
import { CognitoAuth } from '../auth';
import { Sha256 } from '@aws-crypto/sha256-js';
import { bytesToBase64 } from '../bytes';
import { verifiedStorage } from './verifiedStorage';
import { sdkError, FOR_REQUEST_SUGGESTION } from '../sdkError';

export interface CookieOptions {
  httpOnly: boolean;
  secure: boolean;
  sameSite: 'Strict' | 'Lax' | 'None';
  path: string;
  domain?: string;
  maxAge?: number;
  /** Values longer than this many bytes are split across `name.0`, `name.1` and so on. Defaults to 4000. */
  maxCookieSize: number;
}

/** Keeps one request's session in `HttpOnly` cookies named `CognitoAuth.<clientId>.<key>`. Create one per request. */
export class CookieStorageAdapter implements StorageAdapter {
  private readonly prefix: string;
  private readonly cookieOptions: CookieOptions;
  private cookies = new Map<string, string>();
  private dirty = new Set<string>();
  private removed = new Set<string>();

  constructor(clientId: string, options?: Partial<CookieOptions>) {
    this.prefix = `CognitoAuth.${clientId}`;
    this.cookieOptions = {
      httpOnly: true,
      secure: true,
      sameSite: 'Lax',
      path: '/',
      maxCookieSize: 4000,
      ...options,
    };
  }

  async getItem(key: string): Promise<string | null> {
    const name = `${this.prefix}.${key}`;
    const whole = this.cookies.get(name);
    if (whole !== undefined) return whole;
    const parts: string[] = [];
    for (let index = 0; ; index++) {
      const part = this.cookies.get(`${name}.${index}`);
      if (part === undefined) break;
      parts.push(part);
    }
    return parts.length ? parts.join('') : null;
  }

  async setItem(key: string, value: string): Promise<void> {
    const name = `${this.prefix}.${key}`;
    const previous = this.namesFor(key);
    const chunks = this.split(name, value);

    if (chunks.length === 1) {
      this.write(name, chunks[0]);
    } else {
      chunks.forEach((chunk, index) => { this.write(`${name}.${index}`, chunk); });
    }

    // A value that grew or shrank changes how many cookies it occupies, so drop
    // the names it no longer uses or the stale ones would be read back as data.
    const current = new Set(chunks.length === 1 ? [name] : chunks.map((_, index) => `${name}.${index}`));
    for (const stale of previous) {
      if (!current.has(stale)) this.expire(stale);
    }
  }

  async removeItem(key: string): Promise<void> {
    for (const name of this.namesFor(key)) this.expire(name);
  }

  private namesFor(key: string): string[] {
    const name = `${this.prefix}.${key}`;
    const names: string[] = [];
    if (this.cookies.has(name)) names.push(name);
    for (const existing of this.cookies.keys()) {
      if (/^\.\d+$/.test(existing.slice(name.length)) && existing.startsWith(`${name}.`)) names.push(existing);
    }
    return names;
  }

  private write(name: string, value: string): void {
    this.cookies.set(name, value);
    this.dirty.add(name);
    this.removed.delete(name);
  }

  private expire(name: string): void {
    this.cookies.delete(name);
    this.dirty.delete(name);
    this.removed.add(name);
  }

  /**
   * Splits a value so that each `name=value` pair stays under maxCookieSize once
   * percent-encoded. Iterates code points, so a boundary never lands between the
   * halves of a surrogate pair, which encodeURIComponent would reject.
   */
  private split(name: string, value: string): string[] {
    const budget = this.cookieOptions.maxCookieSize - name.length - 'name.0='.length;
    if (budget <= 0 || encodeURIComponent(value).length <= budget) return [value];

    const chunks: string[] = [];
    let chunk = '';
    let encodedLength = 0;
    for (const codePoint of value) {
      const size = encodeURIComponent(codePoint).length;
      if (chunk !== '' && encodedLength + size > budget) {
        chunks.push(chunk);
        chunk = '';
        encodedLength = 0;
      }
      chunk += codePoint;
      encodedLength += size;
    }
    if (chunk !== '') chunks.push(chunk);
    return chunks;
  }

  /** Reads the session from the request's `Cookie` header. */
  loadFromRequest(cookieHeader: string): void {
    cookieHeader.split(';').forEach((pair) => {
      const [name, ...rest] = pair.trim().split('=');
      if (name.startsWith(`${this.prefix}.`)) {
        try {
          this.cookies.set(name, decodeURIComponent(rest.join('=')));
        } catch {
          // Ignore cookies with malformed % encoded input rather than throwing on untrusted input
        }
      }
    });
  }

  /** Returns a `Set-Cookie` header for every cookie that changed. Append all of them to the response. */
  getSetCookieHeaders(): string[] {
    const headers: string[] = [];
    for (const name of this.dirty) {
      const value = this.cookies.get(name) ?? '';
      const parts = [`${name}=${encodeURIComponent(value)}`];
      this.appendAttributes(parts);
      if (this.cookieOptions.maxAge !== undefined) parts.push(`Max-Age=${this.cookieOptions.maxAge}`);
      headers.push(parts.join('; '));
    }
    // Emit an immediately expiring header for each removed cookie so the browser clears it.
    for (const name of this.removed) {
      const parts = [`${name}=`];
      this.appendAttributes(parts);
      parts.push('Max-Age=0');
      headers.push(parts.join('; '));
    }
    if (this.dirty.size > 0) this.warnIfTooLarge();
    return headers;
  }

  private warnIfTooLarge(): void {
    if (warnedAboutSize) return;
    let total = 0;
    for (const [name, value] of this.cookies) total += name.length + encodeURIComponent(value).length + 3;
    if (total <= MAX_COOKIE_HEADER_BYTES) return;
    warnedAboutSize = true;
    console.warn(
      `amazon-cognito-identity-js: this session's cookies total ${total} bytes. Many servers and proxies reject `
      + 'request headers over 8 KB, and Node rejects them over 16 KB, with HTTP 431. Keep large sessions in a '
      + 'server-side session store instead (see "Cookies and other session stores" in the README).',
    );
  }

  private appendAttributes(parts: string[]): void {
    if (this.cookieOptions.httpOnly) parts.push('HttpOnly');
    if (this.cookieOptions.secure) parts.push('Secure');
    if (this.cookieOptions.sameSite) parts.push(`SameSite=${this.cookieOptions.sameSite}`);
    if (this.cookieOptions.path) parts.push(`Path=${this.cookieOptions.path}`);
    if (this.cookieOptions.domain) parts.push(`Domain=${this.cookieOptions.domain}`);
  }
}

const MAX_COOKIE_HEADER_BYTES = 8192;

let warnedAboutSize = false;

/** Computes the `SECRET_HASH` that Cognito expects from confidential clients. */
export function computeSecretHash(clientSecret: string, username: string, clientId: string): string {
  // An empty secret would silently fall back to a plain SHA-256 rather than an
  // HMAC, producing a hash Cognito rejects, so refuse it here.
  if (!clientSecret) throw sdkError('clientSecret is required', 'ConfigurationException', "Pass the app client's secret.");
  const hmac = new Sha256(clientSecret);
  hmac.update(username + clientId);
  return bytesToBase64(hmac.digestSync());
}

function requestScopeError(): Error {
  return sdkError('Call forRequest(storage) for each request before using this server auth instance', 'ConfigurationException', FOR_REQUEST_SUGGESTION);
}

function clientSecretResolver(clientSecret: string | ClientSecretProvider): () => Promise<string> {
  if (typeof clientSecret === 'string') {
    if (!clientSecret) throw sdkError('clientSecret must not be empty', 'ConfigurationException', "Pass the app client's secret, or leave clientSecret out if the app client has none.");
    return async () => clientSecret;
  }
  if (typeof clientSecret !== 'function') {
    throw sdkError('clientSecret must be a string or a function that returns one', 'ConfigurationException', "Pass the secret as a string, or as a function such as () => getSecret('cognito-client-secret').");
  }
  return async () => {
    const value: unknown = await clientSecret();
    if (typeof value !== 'string' || !value) {
      throw sdkError('clientSecret function must return a non-empty string', 'ConfigurationException', "Make the clientSecret function return the app client's secret as a string.");
    }
    return value;
  };
}

const requestScopeGuard: StorageAdapter = {
  getItem: () => { throw requestScopeError(); },
  setItem: () => { throw requestScopeError(); },
  removeItem: () => { throw requestScopeError(); },
};

function endpointIssuers(config: Omit<CognitoServerAuthConfig, 'clientSecret'>): string[] | undefined {
  const { endpoint, userPoolId } = config;
  if (endpoint === undefined || !userPoolId) return undefined;
  const region = config.region ?? userPoolId.split('_')[0];
  let base: unknown;
  try {
    base = typeof endpoint === 'function' ? endpoint(region) : endpoint;
  } catch {
    return undefined;
  }
  if (typeof base !== 'string' || base === '') return undefined;
  const root = base.endsWith('/') ? base.slice(0, -1) : base;
  if (root === `https://cognito-idp.${region}.amazonaws.com`) return undefined;
  let url: URL;
  try {
    url = new URL(root);
  } catch {
    return undefined;
  }
  const loopback = url.hostname === 'localhost' || url.hostname === '127.0.0.1' || url.hostname === '[::1]';
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback)) return undefined;
  const issuers = [`${root}/${userPoolId}`];
  if (url.protocol === 'https:' && url.hostname.startsWith('cognito-idp') && url.hostname.endsWith('.amazonaws.com')) {
    issuers.push(`${root.replace(`//${url.hostname}`, `//issuer-${url.hostname}`)}/${userPoolId}`);
  }
  return issuers;
}

export class CognitoServerAuth extends CognitoAuth {
  private readonly serverConfig: CognitoServerAuthConfig;

  constructor(config: CognitoServerAuthConfig, storage?: StorageAdapter) {
    const { clientSecret, ...rest } = config;
    const resolveSecret = clientSecret === undefined ? undefined : clientSecretResolver(clientSecret);
    super(rest, storage ? verifiedStorage(storage, { ...rest, endpointIssuers: endpointIssuers(rest) }) : requestScopeGuard, false);
    this.serverConfig = config;
    // A public client has no secret, so no hash is added to any request.
    if (resolveSecret) {
      this.secretHasher = async (username) => computeSecretHash(await resolveSecret(), username, rest.clientId);
      this.clientSecret = resolveSecret;
    }
    this.requestScopeRequired = storage === undefined;
  }

  protected override withStorage(storage: StorageAdapter): CognitoAuth {
    return new CognitoServerAuth(this.serverConfig, storage);
  }
}

/**
 * Creates the server-side client. Create it once and call `forRequest(storage)` for each request.
 * It verifies every token it reads from storage against the user pool's signing keys.
 */
export function createCognitoServerAuth(config: CognitoServerAuthConfig): CognitoServerAuth {
  return new CognitoServerAuth(config);
}
