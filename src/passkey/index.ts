import { deserializeJsonToPkcGetOptions, serializePkcWithAssertionToJson, deserializeJsonToPkcCreationOptions, serializePkcWithAttestationToJson } from './serde';
import {
  assertCredentialIsPkcWithAuthenticatorAssertionResponse,
  assertCredentialIsPkcWithAuthenticatorAttestationResponse,
  type PasskeyGetOptionsJson,
  type PasskeyGetResultJson,
  type PasskeyCreateOptionsJson,
  type PasskeyCreateResultJson,
} from './types';
import { assertPasskeyError, toPasskeyError } from './errors';

export function getIsPasskeySupported(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof navigator !== 'undefined' &&
    window.isSecureContext === true &&
    'credentials' in navigator &&
    typeof window.PublicKeyCredential === 'function'
  );
}

export async function getPasskey(input: PasskeyGetOptionsJson): Promise<PasskeyGetResultJson> {
  try {
    assertPasskeyError(getIsPasskeySupported(), 'PasskeyNotSupported');
    const publicKey = deserializeJsonToPkcGetOptions(input);
    const credential = await navigator.credentials.get({ publicKey });
    assertCredentialIsPkcWithAuthenticatorAssertionResponse(credential);
    return serializePkcWithAssertionToJson(credential);
  } catch (err) {
    throw toPasskeyError(err, { NotAllowedError: 'PasskeyAuthenticationCanceled' });
  }
}

export async function registerPasskey(input: PasskeyCreateOptionsJson): Promise<PasskeyCreateResultJson> {
  try {
    assertPasskeyError(getIsPasskeySupported(), 'PasskeyNotSupported');
    const publicKey = deserializeJsonToPkcCreationOptions(input);
    const credential = await navigator.credentials.create({ publicKey });
    assertCredentialIsPkcWithAuthenticatorAttestationResponse(credential);
    return serializePkcWithAttestationToJson(credential);
  } catch (err) {
    throw toPasskeyError(err, { InvalidStateError: 'PasskeyAlreadyExists', NotAllowedError: 'PasskeyRegistrationCanceled' });
  }
}

export type { PasskeyGetOptionsJson, PasskeyGetResultJson, PasskeyCreateOptionsJson, PasskeyCreateResultJson } from './types';
