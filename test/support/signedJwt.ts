import { Buffer } from 'buffer';

export interface SigningKey {
  kid: string;
  jwks: { keys: Record<string, unknown>[] };
  sign(payload: Record<string, unknown>, header?: Record<string, unknown>): Promise<string>;
}

const b64url = (bytes: Uint8Array): string =>
  Buffer.from(bytes).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

const encode = (value: unknown): string => b64url(new TextEncoder().encode(JSON.stringify(value)));

export async function createSigningKey(kid = 'test-key'): Promise<SigningKey> {
  const pair = await crypto.subtle.generateKey(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['sign', 'verify'],
  ) as CryptoKeyPair;

  const exported = await crypto.subtle.exportKey('jwk', pair.publicKey) as { n: string; e: string };

  return {
    kid,
    jwks: { keys: [{ kty: 'RSA', n: exported.n, e: exported.e, kid, alg: 'RS256', use: 'sig' }] },
    async sign(payload, header = {}) {
      const signingInput = `${encode({ alg: 'RS256', kid, ...header })}.${encode(payload)}`;
      const signature = await crypto.subtle.sign(
        'RSASSA-PKCS1-v1_5',
        pair.privateKey,
        new TextEncoder().encode(signingInput),
      );
      return `${signingInput}.${b64url(new Uint8Array(signature))}`;
    },
  };
}

export const unsignedJwt = (claims: Record<string, unknown>): string =>
  `${encode({ alg: 'none' })}.${encode(claims)}.`;
