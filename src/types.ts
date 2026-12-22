import { utf8Decode } from './bytes';

// ============================================================
// Configuration
// ============================================================

/** Where the SDK keeps tokens. Implement these three methods to use any store, such as `AsyncStorage` or IndexedDB. */
export interface StorageAdapter {
  getItem(key: string): Promise<string | null>;
  setItem(key: string, value: string): Promise<void>;
  removeItem(key: string): Promise<void>;
}

// Operations that can be opted into MRR, but Cognito currently only supports active-passive
/** Every operation that `mrrConfig.operations` can list. */
export const MRR_OPERATIONS = [
  'signIn',
  'confirmSignIn',
  'autoSignIn',
  'signUp',
  'confirmSignUp',
  'resendSignUpCode',
  'resetPassword',
  'confirmResetPassword',
  'updatePassword',
  'fetchUserAttributes',
  'updateUserAttribute',
  'updateUserAttributes',
  'deleteUserAttributes',
  'sendUserAttributeVerificationCode',
  'confirmUserAttribute',
  'fetchMFAPreference',
  'updateMFAPreference',
  'setUpTOTP',
  'verifyTOTPSetup',
  'associateWebAuthnCredential',
  'listWebAuthnCredentials',
  'deleteWebAuthnCredential',
  'deleteUser',
  'signOut',
  'refreshTokens',
] as const;

export type MRROperation = (typeof MRR_OPERATIONS)[number];

export interface MRRFailoverContext {
  operation: MRROperation;
  primaryRegion: string;
  failedRegion: string;
  statusCode: number;
}

export interface MRRRouteContext {
  operation: MRROperation;
  primaryRegion: string;
}

export interface MRRConfig {
  operations: MRROperation[];
  /** Returns the region to retry an operation in after Cognito answers with a 5xx. */
  failoverRegion(context: MRRFailoverContext): string | Promise<string>;
  /** Returns the region an operation starts in, or `undefined` for the primary region. */
  routeRegion?(context: MRRRouteContext): string | undefined | Promise<string | undefined>;
}

export interface CognitoAuthConfig {
  userPoolId: string;
  clientId: string;
  /** Defaults to the prefix of `userPoolId`. */
  region?: string;
  /** Sends requests somewhere other than Cognito's default endpoint. Must use `https://`, except on localhost, 127.0.0.1 or [::1]. */
  endpoint?: string | ((region: string) => string);
  /** Sends every Cognito request through this function instead of the global `fetch`, for example to add `credentials: 'include'`. */
  fetch?: (url: string, init: RequestInit) => Promise<Response>;
  /** Defaults to `localStorage` in a browser and to memory elsewhere. */
  tokenStorage?: StorageAdapter;
  /** Seconds before expiry at which tokens are refreshed. Defaults to 60. */
  tokenRefreshThreshold?: number;
  /** What `fetchAuthSession` does when an early refresh fails: return the still-valid tokens (default) or throw (`'strict'`). */
  refreshStrategy?: 'proactive-with-fallback' | 'strict';
  /** Lets operations use a multi-region replica of the user pool. */
  mrrConfig?: MRRConfig;
}

export interface TokenEvent {
  type: 'SIGN_IN' | 'TOKEN_UPDATE' | 'SIGN_OUT';
  clientId: string;
  stamp?: string;
  sub?: string;
  at?: number;
  global?: boolean;
}

export type AuthEvent =
  | { event: 'signedIn'; data: AuthUser }
  | { event: 'signedOut' }
  | { event: 'tokenRefresh' }
  | { event: 'tokenRefresh_failure'; data: { error?: Error } };

export interface CrossTabSyncAdapter {
  start(onEvent: (event: TokenEvent) => void): void;
  broadcast(event: TokenEvent): void;
  stop(): void;
}

export type ClientSecretProvider = () => string | Promise<string>;

export interface CognitoServerAuthConfig extends CognitoAuthConfig {
  /** The app client's secret, or a function that returns it, for confidential clients. */
  clientSecret?: string | ClientSecretProvider;
}

// ============================================================
// Tokens
// ============================================================

type JsonPrimitive = null | string | number | boolean;
type JsonArray = (JsonPrimitive | JsonObject | JsonArray)[];
interface JsonObject {
  [x: string]: JsonPrimitive | JsonArray | JsonObject;
}

interface JwtPayloadStandardFields {
  exp?: number;
  iss?: string;
  aud?: string | string[];
  nbf?: number;
  iat?: number;
  scope?: string;
  jti?: string;
  sub?: string;
}

export type JwtPayload = JwtPayloadStandardFields & JsonObject;

export interface JWT {
  payload: JwtPayload;
  toString(): string;
}

export interface AuthTokens {
  idToken?: JWT;
  accessToken: JWT;
}

export interface FetchAuthSessionOptions {
  /** Refreshes the tokens now, even when they are not close to expiring. */
  forceRefresh?: boolean;
  clientMetadata?: ClientMetadata;
}

export interface AuthSession {
  tokens?: AuthTokens;
  credentials?: {
    accessKeyId: string;
    secretAccessKey: string;
    sessionToken?: string;
    expiration?: Date;
  };
  identityId?: string;
  userSub?: string;
}

function invalidToken(message: string): CognitoAuthError {
  const error = new CognitoAuthError(message, 'InvalidTokenException');
  error.recoverySuggestion = 'Pass a JWT string, for example tokens.accessToken.toString().';
  return error;
}

/** Decodes a JWT without verifying its signature. */
export function decodeJWT(token: string): JWT {
  const tokenParts = token.split('.');
  if (tokenParts.length !== 3) {
    throw invalidToken('Invalid token');
  }
  try {
    const base64 = tokenParts[1].replace(/-/g, '+').replace(/_/g, '/');
    const bytes = Uint8Array.from(atob(base64), (char) => char.charCodeAt(0));
    const payload = JSON.parse(utf8Decode(bytes)) as unknown;
    if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) {
      throw invalidToken('Invalid token payload');
    }
    return {
      toString: () => token,
      payload: payload as JwtPayload,
    };
  } catch {
    throw invalidToken('Invalid token payload');
  }
}

// ============================================================
// User
// ============================================================

export type ClientMetadata = Record<string, string>;

export type ValidationData = Record<string, string>;

export type AuthFlowType =
  | 'USER_AUTH'
  | 'USER_SRP_AUTH'
  | 'CUSTOM_WITH_SRP'
  | 'CUSTOM_WITHOUT_SRP'
  | 'USER_PASSWORD_AUTH';

export interface CognitoAuthSignInDetails {
  loginId?: string;
  authFlowType?: AuthFlowType;
}

export interface AuthUser {
  username: string;
  userId: string;
  signInDetails?: CognitoAuthSignInDetails;
}

export type GetCurrentUserOutput = AuthUser;

export type AuthUserAttributes = Partial<Record<string, string>>;

export interface AuthUserAttribute {
  attributeKey: string;
  value: string;
}

export type FetchUserAttributesOutput = AuthUserAttributes;

// ============================================================
// Auth Errors
// ============================================================

export type CognitoServiceErrorName =
  | 'AliasExistsException'
  | 'CodeDeliveryFailureException'
  | 'CodeMismatchException'
  | 'ConcurrentModificationException'
  | 'DeviceKeyExistsException'
  | 'EnableSoftwareTokenMFAException'
  | 'ExpiredCodeException'
  | 'FeatureUnavailableInTierException'
  | 'ForbiddenException'
  | 'InternalErrorException'
  | 'InvalidEmailRoleAccessPolicyException'
  | 'InvalidLambdaResponseException'
  | 'InvalidParameterException'
  | 'InvalidPasswordException'
  | 'InvalidSmsRoleAccessPolicyException'
  | 'InvalidSmsRoleTrustRelationshipException'
  | 'InvalidUserPoolConfigurationException'
  | 'LimitExceededException'
  | 'MFAMethodNotFoundException'
  | 'NotAuthorizedException'
  | 'OperationNotEnabledException'
  | 'PasswordHistoryPolicyViolationException'
  | 'PasswordResetRequiredException'
  | 'RefreshTokenReuseException'
  | 'ResourceNotFoundException'
  | 'SoftwareTokenMFANotFoundException'
  | 'TooManyFailedAttemptsException'
  | 'TooManyRequestsException'
  | 'UnauthorizedException'
  | 'UnexpectedLambdaException'
  | 'UnsupportedOperationException'
  | 'UnsupportedTokenTypeException'
  | 'UserLambdaValidationException'
  | 'UserNotConfirmedException'
  | 'UserNotFoundException'
  | 'UsernameExistsException'
  | 'WebAuthnChallengeNotFoundException'
  | 'WebAuthnClientMismatchException'
  | 'WebAuthnConfigurationMissingException'
  | 'WebAuthnCredentialNotSupportedException'
  | 'WebAuthnNotEnabledException'
  | 'WebAuthnOriginNotAllowedException'
  | 'WebAuthnRelyingPartyMismatchException';

export type SdkErrorName =
  | 'AuthUserPoolException'
  | 'AutoSignInException'
  | 'ConfigurationException'
  | 'EmptySignInPassword'
  | 'InvalidEncodingException'
  | 'InvalidTokenException'
  | 'InvalidUserPoolId'
  | 'MissingPolyfill'
  | 'NetworkError'
  | 'RequestTimeoutError'
  | 'SignInException'
  | 'SignInRestartRequiredException'
  | 'TokenRefreshException'
  | 'TokenVerificationException'
  | 'UserAlreadyAuthenticatedException'
  | 'UserUnAuthenticatedException'
  | PasskeyErrorCode;

export type CognitoAuthErrorName = CognitoServiceErrorName | SdkErrorName | (string & Record<never, never>);

/**
 * Every error the SDK throws. `name` is the Cognito error type or the SDK's own error name.
 * `recoverySuggestion` says how to fix errors that come from your code or configuration.
 */
export class CognitoAuthError extends Error {
  public statusCode?: number;
  public recoverySuggestion?: string;
  public underlyingError?: unknown;
  constructor(
    message: string,
    public readonly name: CognitoAuthErrorName,
  ) {
    super(message);
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export class NotAuthorizedException extends CognitoAuthError {
  constructor(message = 'Not authorized') {
    super(message, 'NotAuthorizedException');
  }
}

export class UserNotFoundException extends CognitoAuthError {
  constructor(message = 'User not found') {
    super(message, 'UserNotFoundException');
  }
}

export class UsernameExistsException extends CognitoAuthError {
  constructor(message = 'Username already exists') {
    super(message, 'UsernameExistsException');
  }
}

export class CodeMismatchException extends CognitoAuthError {
  constructor(message = 'Invalid verification code') {
    super(message, 'CodeMismatchException');
  }
}

export class ExpiredCodeException extends CognitoAuthError {
  constructor(message = 'Verification code has expired') {
    super(message, 'ExpiredCodeException');
  }
}

export class PasswordResetRequiredException extends CognitoAuthError {
  constructor(message = 'Password reset required') {
    super(message, 'PasswordResetRequiredException');
  }
}

export class InvalidPasswordException extends CognitoAuthError {
  constructor(message = 'Invalid password') {
    super(message, 'InvalidPasswordException');
  }
}

export class TooManyRequestsException extends CognitoAuthError {
  constructor(message = 'Too many requests') {
    super(message, 'TooManyRequestsException');
  }
}

export class AutoSignInException extends CognitoAuthError {
  constructor(message = 'The autoSignIn flow has not started, or has been cancelled/completed.') {
    super(message, 'AutoSignInException');
    this.recoverySuggestion = 'Please try to use the signIn API or log out before starting a new autoSignIn flow.';
  }
}

export class SignInRestartRequiredException extends CognitoAuthError {
  constructor(message = 'The sign-in could not continue in this region. Call signIn again to restart it.') {
    super(message, 'SignInRestartRequiredException');
  }
}

export class UserUnAuthenticatedException extends CognitoAuthError {
  constructor(message = 'User needs to be authenticated to call this API.') {
    super(message, 'UserUnAuthenticatedException');
    this.recoverySuggestion = 'Sign in before calling this API again.';
  }
}

export class UserAlreadyAuthenticatedException extends CognitoAuthError {
  constructor(message = 'There is already a signed in user.') {
    super(message, 'UserAlreadyAuthenticatedException');
    this.recoverySuggestion = 'Call signOut before calling signIn again.';
  }
}

export class InvalidUserPoolIdException extends CognitoAuthError {
  constructor(message = 'Invalid user pool id provided.') {
    super(message, 'InvalidUserPoolId');
    this.recoverySuggestion = 'Use the full user pool ID including its region prefix, for example us-east-1_abcdefghi.';
  }
}

export type PasskeyErrorCode =
  | 'PasskeyNotSupported'
  | 'PasskeyAlreadyExists'
  | 'InvalidPasskeyRegistrationOptions'
  | 'InvalidPasskeyAuthenticationOptions'
  | 'RelyingPartyMismatch'
  | 'PasskeyRegistrationFailed'
  | 'PasskeyRetrievalFailed'
  | 'PasskeyRegistrationCanceled'
  | 'PasskeyAuthenticationCanceled'
  | 'PasskeyOperationAborted'
  | 'Unknown';

export class PasskeyError extends CognitoAuthError {
  constructor(name: PasskeyErrorCode, message: string, recoverySuggestion?: string, underlyingError?: unknown) {
    super(message, name);
    this.recoverySuggestion = recoverySuggestion;
    this.underlyingError = underlyingError;
  }
}

export function assertAuthTokens(tokens?: AuthTokens): asserts tokens is AuthTokens {
  if (!tokens || !tokens.accessToken) {
    throw new UserUnAuthenticatedException();
  }
}

// ============================================================
// Sign-In State Machine
// ============================================================

export type SignInNextStep =
  | { signInStep: 'DONE' }
  | { signInStep: 'CONFIRM_SIGN_UP' }
  | { signInStep: 'CONFIRM_SIGN_IN_WITH_SMS_CODE'; codeDeliveryDetails: CodeDeliveryDetails }
  | { signInStep: 'CONFIRM_SIGN_IN_WITH_EMAIL_CODE'; codeDeliveryDetails: CodeDeliveryDetails }
  | { signInStep: 'CONFIRM_SIGN_IN_WITH_TOTP_CODE' }
  | { signInStep: 'CONFIRM_SIGN_IN_WITH_CUSTOM_CHALLENGE'; additionalInfo?: Record<string, string> }
  | { signInStep: 'CONFIRM_SIGN_IN_WITH_NEW_PASSWORD_REQUIRED'; missingAttributes?: string[] }
  | { signInStep: 'CONFIRM_SIGN_IN_WITH_PASSWORD' }
  | { signInStep: 'CONTINUE_SIGN_IN_WITH_MFA_SELECTION'; allowedMFATypes: MFAType[] }
  | { signInStep: 'CONTINUE_SIGN_IN_WITH_MFA_SETUP_SELECTION'; allowedMFATypes: MFAType[] }
  | { signInStep: 'CONTINUE_SIGN_IN_WITH_TOTP_SETUP'; totpSetupDetails: TOTPSetupDetails }
  | { signInStep: 'CONTINUE_SIGN_IN_WITH_EMAIL_SETUP' }
  | { signInStep: 'CONTINUE_SIGN_IN_WITH_FIRST_FACTOR_SELECTION'; availableFactors: AuthFactorType[] }
  | { signInStep: 'RESET_PASSWORD' }
  | { signInStep: 'COMPLETE_AUTO_SIGN_IN' };

export type MFAType = 'SMS' | 'TOTP' | 'EMAIL';

export type MFAPreference = 'ENABLED' | 'DISABLED' | 'PREFERRED' | 'NOT_PREFERRED';

/** Passkey MFA is on or off. It has no preferred setting, because it applies only when a passkey is the first factor. */
export type WebAuthnMFAPreference = 'ENABLED' | 'DISABLED';

export type AuthFactorType = 'WEB_AUTHN' | 'EMAIL_OTP' | 'SMS_OTP' | 'PASSWORD' | 'PASSWORD_SRP';

export interface CodeDeliveryDetails {
  destination?: string;
  deliveryMedium?: 'SMS' | 'EMAIL';
  attributeName?: string;
}

export interface TOTPSetupDetails {
  sharedSecret: string;
  getSetupUri(appName: string, accountName?: string): URL;
}

// ============================================================
// Sign-Up NextStep
// ============================================================

export type SignUpNextStep =
  | { signUpStep: 'DONE' }
  | { signUpStep: 'CONFIRM_SIGN_UP'; codeDeliveryDetails: CodeDeliveryDetails }
  | { signUpStep: 'COMPLETE_AUTO_SIGN_IN' };

// ============================================================
// Inputs
// ============================================================

export interface SignInOptions {
  /** Defaults to `'USER_SRP_AUTH'`. */
  authFlowType?: AuthFlowType;
  /** With `authFlowType: 'USER_AUTH'`, the factor to try first, such as `'WEB_AUTHN'` or `'EMAIL_OTP'`. */
  preferredChallenge?: AuthFactorType;
  clientMetadata?: ClientMetadata;
}

export interface SignInInput {
  username: string;
  password?: string;
  options?: SignInOptions;
}

export interface SignUpInput {
  username: string;
  password?: string;
  options?: {
    userAttributes?: Record<string, string>;
    validationData?: ValidationData;
    autoSignIn?: boolean | SignInOptions;
    clientMetadata?: ClientMetadata;
  };
}

export interface ConfirmSignUpInput {
  username: string;
  confirmationCode: string;
  options?: {
    clientMetadata?: ClientMetadata;
    forceAliasCreation?: boolean;
  };
}

export interface ResendSignUpCodeInput {
  username: string;
  options?: {
    clientMetadata?: ClientMetadata;
  };
}

export interface ConfirmSignInInput {
  challengeResponse: string;
  options?: {
    clientMetadata?: ClientMetadata;
    friendlyDeviceName?: string;
    userAttributes?: Record<string, string>;
  };
}

export interface SignOutInput {
  /** Signs the user out of every device, not just this one. */
  global: boolean;
}

export interface ResetPasswordInput {
  username: string;
  options?: {
    clientMetadata?: ClientMetadata;
  };
}

export interface ConfirmResetPasswordInput {
  username: string;
  confirmationCode: string;
  newPassword: string;
  options?: {
    clientMetadata?: ClientMetadata;
  };
}

export interface UpdatePasswordInput {
  oldPassword: string;
  newPassword: string;
}

export interface UpdateUserAttributeInput {
  userAttribute: AuthUserAttribute;
  options?: {
    clientMetadata?: ClientMetadata;
  };
}

export interface UpdateUserAttributesInput {
  userAttributes: Record<string, string>;
  options?: {
    clientMetadata?: ClientMetadata;
  };
}

export interface DeleteUserAttributesInput {
  userAttributeKeys: [string, ...string[]];
}

export interface SendUserAttributeVerificationCodeInput {
  userAttributeKey: string;
  options?: {
    clientMetadata?: ClientMetadata;
  };
}

export interface ConfirmUserAttributeInput {
  userAttributeKey: string;
  confirmationCode: string;
}

export interface UpdateMFAPreferenceInput {
  sms?: MFAPreference;
  totp?: MFAPreference;
  email?: MFAPreference;
  /**
   * Passkey MFA. When on, a passkey sign-in with user verification counts as MFA, so a user with another MFA
   * method can sign in with a passkey alone. Needs the user pool's `FactorConfiguration` set to
   * `MULTI_FACTOR_WITH_USER_VERIFICATION`, a registered passkey, and another MFA method on the user.
   */
  webauthn?: WebAuthnMFAPreference;
}

export interface VerifyTOTPSetupInput {
  code: string;
  options?: {
    friendlyDeviceName?: string;
  };
}

// ============================================================
// Outputs
// ============================================================

export interface SignInOutput {
  isSignedIn: boolean;
  nextStep: SignInNextStep;
}

export type ConfirmSignInOutput = SignInOutput;

export interface SignUpOutput {
  isSignUpComplete: boolean;
  userId?: string;
  nextStep: SignUpNextStep;
}

export type ConfirmSignUpOutput = SignUpOutput;

export type ResendSignUpCodeOutput = CodeDeliveryDetails;

export interface ResetPasswordOutput {
  isPasswordReset: boolean;
  nextStep: {
    resetPasswordStep: 'CONFIRM_RESET_PASSWORD_WITH_CODE' | 'DONE';
    codeDeliveryDetails?: CodeDeliveryDetails;
  };
}

export interface UpdateUserAttributeOutput {
  isUpdated: boolean;
  nextStep: {
    updateAttributeStep: 'CONFIRM_ATTRIBUTE_WITH_CODE' | 'DONE';
    codeDeliveryDetails?: CodeDeliveryDetails;
  };
}

export type UpdateUserAttributesOutput = Record<string, UpdateUserAttributeOutput>;

export type SendUserAttributeVerificationCodeOutput = CodeDeliveryDetails;

export interface FetchMFAPreferenceOutput {
  enabled?: MFAType[];
  preferred?: MFAType;
  /**
   * Passkey MFA, the same values `updateMFAPreference` takes for `webauthn`. Undefined when the user has no MFA
   * method on, like `enabled`.
   */
  webauthn?: WebAuthnMFAPreference;
}

export type SetUpTOTPOutput = TOTPSetupDetails;

// ============================================================
// WebAuthn
// ============================================================

export interface AuthWebAuthnCredential {
  credentialId: string | undefined;
  friendlyCredentialName: string | undefined;
  relyingPartyId: string | undefined;
  authenticatorAttachment?: string;
  authenticatorTransports: string[] | undefined;
  createdAt: Date | undefined;
}

export interface ListWebAuthnCredentialsInput {
  pageSize?: number;
  nextToken?: string;
}

export interface ListWebAuthnCredentialsOutput {
  credentials: AuthWebAuthnCredential[];
  nextToken?: string;
}

export interface DeleteWebAuthnCredentialInput {
  credentialId: string;
}
