import { convertArrayBufferToBase64Url, convertBase64UrlToArrayBuffer } from './convert';
import type {
  PasskeyGetOptionsJson,
  PasskeyGetResultJson,
  PkcAssertionResponse,
  PkcWithAuthenticatorAssertionResponse,
  PasskeyCreateOptionsJson,
  PasskeyCreateResultJson,
  PkcAttestationResponse,
  PkcWithAuthenticatorAttestationResponse,
} from './types';

export function deserializeJsonToPkcGetOptions(
  input: PasskeyGetOptionsJson,
): PublicKeyCredentialRequestOptions {
  const allowCredentials: PublicKeyCredentialDescriptor[] = (input.allowCredentials ?? []).map(
    (cred) => ({
      id: convertBase64UrlToArrayBuffer(cred.id),
      type: cred.type as PublicKeyCredentialType,
      transports: cred.transports as AuthenticatorTransport[] | undefined,
    }),
  );

  return {
    ...input,
    challenge: convertBase64UrlToArrayBuffer(input.challenge),
    allowCredentials,
  };
}

export function serializePkcWithAssertionToJson(
  credential: PkcWithAuthenticatorAssertionResponse,
): PasskeyGetResultJson {
  const response: PkcAssertionResponse = {
    clientDataJSON: convertArrayBufferToBase64Url(credential.response.clientDataJSON),
    authenticatorData: convertArrayBufferToBase64Url(credential.response.authenticatorData),
    signature: convertArrayBufferToBase64Url(credential.response.signature),
  };

  if (credential.response.userHandle) {
    response.userHandle = convertArrayBufferToBase64Url(credential.response.userHandle);
  }

  const result: PasskeyGetResultJson = {
    id: credential.id,
    rawId: convertArrayBufferToBase64Url(credential.rawId),
    type: credential.type,
    clientExtensionResults: credential.getClientExtensionResults(),
    response,
  };

  if (credential.authenticatorAttachment) {
    result.authenticatorAttachment = credential.authenticatorAttachment;
  }

  return result;
}


export function deserializeJsonToPkcCreationOptions(
  input: PasskeyCreateOptionsJson,
): PublicKeyCredentialCreationOptions {
  const excludeCredentials: PublicKeyCredentialDescriptor[] = (input.excludeCredentials ?? []).map(
    (cred) => ({
      id: convertBase64UrlToArrayBuffer(cred.id),
      type: cred.type as PublicKeyCredentialType,
      transports: cred.transports as AuthenticatorTransport[] | undefined,
    }),
  );

  return {
    ...input,
    challenge: convertBase64UrlToArrayBuffer(input.challenge),
    user: {
      ...input.user,
      id: convertBase64UrlToArrayBuffer(input.user.id),
    },
    pubKeyCredParams: input.pubKeyCredParams as PublicKeyCredentialParameters[],
    attestation: input.attestation as AttestationConveyancePreference | undefined,
    excludeCredentials,
  };
}

export function serializePkcWithAttestationToJson(
  credential: PkcWithAuthenticatorAttestationResponse,
): PasskeyCreateResultJson {
  const response = credential.response;
  const attestation: PkcAttestationResponse = {
    clientDataJSON: convertArrayBufferToBase64Url(response.clientDataJSON),
    attestationObject: convertArrayBufferToBase64Url(response.attestationObject),
  };

  if (typeof response.getTransports === 'function') {
    attestation.transports = response.getTransports();
  }
  if (typeof response.getPublicKeyAlgorithm === 'function') {
    attestation.publicKeyAlgorithm = response.getPublicKeyAlgorithm();
  }
  if (typeof response.getAuthenticatorData === 'function') {
    attestation.authenticatorData = convertArrayBufferToBase64Url(response.getAuthenticatorData());
  }
  if (typeof response.getPublicKey === 'function') {
    const publicKey = response.getPublicKey();
    if (publicKey) attestation.publicKey = convertArrayBufferToBase64Url(publicKey);
  }

  const result: PasskeyCreateResultJson = {
    id: credential.id,
    rawId: convertArrayBufferToBase64Url(credential.rawId),
    type: credential.type,
    clientExtensionResults: credential.getClientExtensionResults(),
    response: attestation,
  };

  if (credential.authenticatorAttachment) {
    result.authenticatorAttachment = credential.authenticatorAttachment;
  }

  return result;
}
