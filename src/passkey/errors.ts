import { PasskeyError, type PasskeyErrorCode } from '../types';

type KnownPasskeyErrorCode = Exclude<PasskeyErrorCode, 'Unknown'>;

const ABORT_OR_CANCEL_RECOVERY_SUGGESTION =
  'User may have canceled the ceremony or another interruption has occurred. Check underlying error for details.';
const MISCONFIGURATION_RECOVERY_SUGGESTION =
  'Ensure your user pool is configured to support the WEB_AUTHN as an authentication factor.';
const NOT_SUPPORTED_RECOVERY_SUGGESTION =
  'Passkeys may not be supported on this device. Ensure your application is running in a secure context (HTTPS) and Web Authentication API is supported.';

const PASSKEY_ERRORS: Record<KnownPasskeyErrorCode, { message: string; recoverySuggestion: string }> = {
  PasskeyNotSupported: { message: 'Passkeys may not be supported on this device.', recoverySuggestion: NOT_SUPPORTED_RECOVERY_SUGGESTION },
  InvalidPasskeyRegistrationOptions: { message: 'Invalid passkey registration options.', recoverySuggestion: MISCONFIGURATION_RECOVERY_SUGGESTION },
  InvalidPasskeyAuthenticationOptions: { message: 'Invalid passkey authentication options.', recoverySuggestion: MISCONFIGURATION_RECOVERY_SUGGESTION },
  PasskeyRegistrationFailed: { message: 'Device failed to create passkey.', recoverySuggestion: NOT_SUPPORTED_RECOVERY_SUGGESTION },
  PasskeyRetrievalFailed: {
    message: 'Device failed to retrieve passkey.',
    recoverySuggestion: 'Passkeys may not be available on this device. Try an alternative authentication factor like PASSWORD, EMAIL_OTP, or SMS_OTP.',
  },
  PasskeyAlreadyExists: {
    message: 'Passkey already exists in authenticator.',
    recoverySuggestion: 'Proceed with existing passkey or try again after deleting the credential.',
  },
  PasskeyRegistrationCanceled: { message: 'Passkey registration ceremony has been canceled.', recoverySuggestion: ABORT_OR_CANCEL_RECOVERY_SUGGESTION },
  PasskeyAuthenticationCanceled: { message: 'Passkey authentication ceremony has been canceled.', recoverySuggestion: ABORT_OR_CANCEL_RECOVERY_SUGGESTION },
  PasskeyOperationAborted: { message: 'Passkey operation has been aborted.', recoverySuggestion: ABORT_OR_CANCEL_RECOVERY_SUGGESTION },
  RelyingPartyMismatch: { message: 'Relying party does not match current domain.', recoverySuggestion: 'Ensure relying party identifier matches current domain.' },
};

export function passkeyError(code: KnownPasskeyErrorCode, underlyingError?: unknown): PasskeyError {
  const { message, recoverySuggestion } = PASSKEY_ERRORS[code];
  return new PasskeyError(code, message, recoverySuggestion, underlyingError);
}

export function assertPasskeyError(condition: boolean, code: KnownPasskeyErrorCode): asserts condition {
  if (!condition) throw passkeyError(code);
}

export function toPasskeyError(err: unknown, named: Partial<Record<string, KnownPasskeyErrorCode>>): PasskeyError {
  if (err instanceof PasskeyError) return err;
  if (err instanceof Error) {
    const code = named[err.name]
      ?? (err.name === 'AbortError' ? 'PasskeyOperationAborted' : err.name === 'SecurityError' ? 'RelyingPartyMismatch' : undefined);
    if (code) return passkeyError(code, err);
  }
  return new PasskeyError('Unknown', 'An unknown error has occurred.', undefined, err);
}
