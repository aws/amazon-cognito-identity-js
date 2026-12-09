import { CognitoAuthError, type StorageAdapter } from '../types';
import { CognitoJwtVerifier, JwtVerifier } from 'aws-jwt-verify';
import { JwtExpiredError } from 'aws-jwt-verify/error';
import { SimpleJwksCache } from 'aws-jwt-verify/jwk';
import type { Fetcher } from 'aws-jwt-verify/https';

type TokenUse = 'access' | 'id';

interface TokenVerifier {
  verify(token: string): Promise<unknown>;
}

interface VerifiedPool {
  userPoolId: string;
  clientId: string;
  endpointIssuers?: string[];
}

const verifiers = new Map<string, TokenVerifier>();

const JWKS_TIMEOUT_MS = 10_000;

const jwksFetcher: Fetcher = {
  async fetch(uri: string): Promise<ArrayBuffer> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), JWKS_TIMEOUT_MS);
    try {
      const response = await fetch(uri, { signal: controller.signal });
      if (!response.ok) throw new CognitoAuthError(`JWKS request to ${uri} failed with ${response.status}`, 'TokenVerificationException');
      return await response.arrayBuffer();
    } finally {
      clearTimeout(timer);
    }
  },
};

let jwksCache = new SimpleJwksCache({ fetcher: jwksFetcher });

export function resetTokenVerifiers(): void {
  verifiers.clear();
  jwksCache = new SimpleJwksCache({ fetcher: jwksFetcher });
}

function issuerOf(token: string): unknown {
  try {
    const payload = token.split('.')[1] ?? '';
    const json = new TextDecoder().decode(Uint8Array.from(atob(payload.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0)));
    return (JSON.parse(json) as { iss?: unknown }).iss;
  } catch {
    return undefined;
  }
}

function endpointVerifier(issuer: string, pool: VerifiedPool, tokenUse: TokenUse): TokenVerifier {
  return JwtVerifier.create({
    issuer,
    audience: tokenUse === 'id' ? pool.clientId : null,
    jwksUri: `${issuer}/.well-known/jwks.json`,
    customJwtCheck: ({ payload }) => {
      if (payload['token_use'] !== tokenUse) throw new CognitoAuthError(`Token use ${String(payload['token_use'])} is not ${tokenUse}`, 'TokenVerificationException');
      if (tokenUse === 'access' && payload['client_id'] !== pool.clientId) throw new CognitoAuthError('Token was issued for another client', 'TokenVerificationException');
    },
  }, { jwksCache });
}

function verifierFor(pool: VerifiedPool, tokenUse: TokenUse, token: string): TokenVerifier {
  const claimed = issuerOf(token);
  const issuer = pool.endpointIssuers?.find((candidate) => candidate === claimed);
  const key = `${pool.userPoolId}|${pool.clientId}|${tokenUse}|${issuer ?? ''}`;
  let verifier = verifiers.get(key);
  if (!verifier) {
    verifier = issuer !== undefined
      ? endpointVerifier(issuer, pool, tokenUse)
      : CognitoJwtVerifier.create({
        userPoolId: pool.userPoolId,
        clientId: pool.clientId,
        tokenUse,
      }, { jwksCache });
    verifiers.set(key, verifier);
  }
  return verifier;
}

function tokenUseFor(key: string): TokenUse | null {
  if (key.endsWith('accessToken')) return 'access';
  if (key.endsWith('idToken')) return 'id';
  return null;
}

function isClockDrift(key: string): boolean {
  return key.endsWith('clockDrift') || key.endsWith('clockDriftUnit');
}

export function verifiedStorage(storage: StorageAdapter, pool: VerifiedPool): StorageAdapter {
  return {
    async getItem(key: string): Promise<string | null> {
      if (isClockDrift(key)) return null;
      const value = await storage.getItem(key);
      const tokenUse = tokenUseFor(key);
      if (value === null || tokenUse === null) return value;

      try {
        await verifierFor(pool, tokenUse, value).verify(value);
        return value;
      } catch (error) {
        if (error instanceof JwtExpiredError) return value;
        return null;
      }
    },
    setItem: (key: string, value: string): Promise<void> => storage.setItem(key, value),
    removeItem: (key: string): Promise<void> => storage.removeItem(key),
  };
}
