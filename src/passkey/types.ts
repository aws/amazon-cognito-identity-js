import { assertPasskeyError } from './errors';

export interface PasskeyGetOptionsJson {
  challenge: string;
  timeout?: number;
  rpId?: string;
  allowCredentials?: {
    id: string;
    type: string;
    transports?: string[];
  }[];
  userVerification?: UserVerificationRequirement;
  extensions?: AuthenticationExtensionsClientInputs;
}

export interface PkcAssertionResponse {
  clientDataJSON: string;
  authenticatorData: string;
  signature: string;
  userHandle?: string;
}

export interface PasskeyGetResultJson {
  id: string;
  rawId: string;
  type: string;
  clientExtensionResults: AuthenticationExtensionsClientOutputs;
  response: PkcAssertionResponse;
  authenticatorAttachment?: string;
}

export type PkcWithAuthenticatorAssertionResponse = PublicKeyCredential & {
  response: AuthenticatorAssertionResponse;
};

export function assertCredentialIsPkcWithAuthenticatorAssertionResponse(
  credential: Credential | null,
): asserts credential is PkcWithAuthenticatorAssertionResponse {
  const response = (credential as PublicKeyCredential | null)?.response as
    | AuthenticatorAssertionResponse
    | undefined;
  assertPasskeyError(
    !!credential && !!response && response.authenticatorData !== undefined && response.signature !== undefined,
    'PasskeyRetrievalFailed',
  );
}

export interface PasskeyCreateOptionsJson {
  challenge: string;
  rp: { id?: string; name: string };
  user: { id: string; name: string; displayName: string };
  pubKeyCredParams: { type: string; alg: number }[];
  timeout?: number;
  excludeCredentials?: { id: string; type: string; transports?: string[] }[];
  authenticatorSelection?: AuthenticatorSelectionCriteria;
  attestation?: string;
  extensions?: AuthenticationExtensionsClientInputs;
}

export function assertValidCredentialCreationOptions(options: unknown): asserts options is PasskeyCreateOptionsJson {
  const candidate = options as Partial<PasskeyCreateOptionsJson> | null | undefined;
  assertPasskeyError(
    !!candidate && !!candidate.challenge && !!candidate.user && !!candidate.rp && !!candidate.pubKeyCredParams,
    'InvalidPasskeyRegistrationOptions',
  );
}

export interface PkcAttestationResponse {
  clientDataJSON: string;
  attestationObject: string;
  transports?: string[];
  publicKeyAlgorithm?: number;
  authenticatorData?: string;
  publicKey?: string;
}

export interface PasskeyCreateResultJson {
  id: string;
  rawId: string;
  type: string;
  clientExtensionResults: AuthenticationExtensionsClientOutputs;
  response: PkcAttestationResponse;
  authenticatorAttachment?: string;
}

export type PkcWithAuthenticatorAttestationResponse = PublicKeyCredential & {
  response: AuthenticatorAttestationResponse;
};

export function assertCredentialIsPkcWithAuthenticatorAttestationResponse(
  credential: Credential | null,
): asserts credential is PkcWithAuthenticatorAttestationResponse {
  const response = (credential as PublicKeyCredential | null)?.response as
    | AuthenticatorAttestationResponse
    | undefined;
  assertPasskeyError(
    !!credential && !!response && response.attestationObject !== undefined && response.clientDataJSON !== undefined,
    'PasskeyRegistrationFailed',
  );
}
