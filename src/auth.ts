import type {
  CognitoAuthConfig,
  StorageAdapter,
  ResetPasswordInput,
  ResetPasswordOutput,
  ConfirmResetPasswordInput,
  UpdatePasswordInput,
  AuthSession,
  AuthTokens,
  AuthUser,
  CognitoAuthSignInDetails,
  FetchAuthSessionOptions,
  FetchUserAttributesOutput,
  FetchMFAPreferenceOutput,
  UpdateMFAPreferenceInput,
  VerifyTOTPSetupInput,
  UpdateUserAttributeOutput,
  UpdateUserAttributeInput,
  UpdateUserAttributesInput,
  UpdateUserAttributesOutput,
  DeleteUserAttributesInput,
  SendUserAttributeVerificationCodeInput,
  ConfirmUserAttributeInput,
  CodeDeliveryDetails,
  MFAType,
  TOTPSetupDetails,
  SignInInput,
  SignInOutput,
  SignOutInput,
  ConfirmSignInInput,
  AuthFactorType,
  SignUpInput,
  SignUpOutput,
  ConfirmSignUpInput,
  ResendSignUpCodeInput,
  TokenEvent,
  CrossTabSyncAdapter,
  AuthEvent,
  MRROperation,
  ClientMetadata,
  ListWebAuthnCredentialsInput,
  ListWebAuthnCredentialsOutput,
  DeleteWebAuthnCredentialInput,
  JwtPayload,
} from './types';
import {
  assertAuthTokens,
  decodeJWT,
  CodeMismatchException,
  AutoSignInException,
  SignInRestartRequiredException,
  CognitoAuthError,
  UserAlreadyAuthenticatedException,
  UserUnAuthenticatedException,
  InvalidUserPoolIdException,
  PasskeyError,
} from './types';
import { resolveEndpoint, cognitoFetch, cognitoFetchOnce, type RequestTarget } from './transport';
import { sdkError, SERVER_ENTRY_SUGGESTION, FOR_REQUEST_SUGGESTION, PASSWORD_SUGGESTION, PENDING_SIGN_IN_SUGGESTION } from './sdkError';
import type { CognitoRequest } from './transport';
import { resolveStorage, createUserPoolStorage, AUTH_KEY_PREFIX } from './storage';
import { RegionStrategy } from './mrr/regionStrategy';
import { getUserContextData } from './userContextData';
import { USER_AGENT } from './version';
import { Sha256 } from '@aws-crypto/sha256-js';
import { base64ToBytes, bytesToBase64, hexToBytes, utf8Encode } from './bytes';
import { AuthenticationHelper } from './srp/index';

import { resetPassword, confirmResetPassword, updatePassword, parseCodeDelivery } from './methods/password';
import { globalSignOut, deleteUser } from './methods/account';
import {
  fetchUserAttributes,
  updateUserAttribute,
  updateUserAttributes,
  deleteUserAttributes,
  sendUserAttributeVerificationCode,
  confirmUserAttribute,
} from './methods/attributes';
import { fetchMFAPreference, updateMFAPreference, setUpTOTP, verifyTOTPSetup, totpSetupDetails } from './methods/mfa';
import { associateWebAuthnCredential, listWebAuthnCredentials, deleteWebAuthnCredential } from './methods/webauthn';
import { defaultCrossTabSync } from './crossTab';

const isRequestCookieStore = (storage?: StorageAdapter): boolean => {
  const candidate = storage as { loadFromRequest?: unknown; getSetCookieHeaders?: unknown } | undefined;
  return typeof candidate?.loadFromRequest === 'function'
    && typeof candidate?.getSetCookieHeaders === 'function';
};

/**
 * Signs users in to a Cognito user pool and keeps their session.
 * Method names, inputs and outputs follow Amplify JS v6 (`aws-amplify/auth`).
 */
export class CognitoAuth {
  private readonly config: Required<Pick<CognitoAuthConfig, 'userPoolId' | 'clientId'>> & CognitoAuthConfig;
  private readonly endpoint: string;
  private readonly resolveRegionEndpoint: (region: string) => string;
  private readonly endpointsByRegion = new Map<string, string>();
  private readonly regionsByEndpoint = new Map<string, string>();
  private readonly region: RegionStrategy;
  private readonly storage: StorageAdapter;
  private readonly poolStorage: StorageAdapter | null;
  private pendingSession: string | null = null;
  private pendingUsername: string | null = null;
  private pendingChallenge: string | null = null;
  private pendingSignInDetails: CognitoAuthSignInDetails | null = null;
  private signInEndpoint: string | null = null;
  private nextSignInRegion: string | null = null;
  private autoSignInEndpoint: string | null = null;
  private autoSignInInput: SignInInput | null = null;
  private autoSignInTimer: ReturnType<typeof setTimeout> | null = null;
  private autoSignInSession: string | null = null;
  private autoSignInReady = false;
  private autoSignInInFlight: Promise<SignInOutput> | null = null;
  private refreshInFlight: Promise<RefreshedTokens> | null = null;
  private refreshStamp: string | undefined;
  private refreshStartedAt = 0;
  private lastRefresh: CompletedRefresh | null = null;
  private sessionGeneration = 0;
  private signOutDepth = 0;
  private crossTabQueue: Promise<void> = Promise.resolve();
  private readonly reportedRefreshFailures = new WeakSet<Promise<RefreshedTokens>>();
  private readonly crossTabSync?: CrossTabSyncAdapter;
  private readonly listeners = new Set<(payload: AuthEvent) => void>();
  private pendingStore: PendingStateStore = processPendingStore;
  private autoSignInStore: PendingStateStore | null = null;
  private signUpStore: PendingStateStore = processPendingStore;
  private autoSignInSaved = false;
  protected secretHasher?: (username: string) => Promise<string>;
  protected clientSecret?: () => Promise<string>;
  protected requestScopeRequired = false;
  private readonly tracksLastAuthUser: boolean;

  /**
   * @param storage Stores tokens under bare keys instead of `config.tokenStorage`. For storage that already belongs to one user.
   * @param crossTabSync Pass `false` to stop syncing sign-in, sign-out and refresh across browser tabs.
   */
  constructor(config: CognitoAuthConfig, storage?: StorageAdapter, crossTabSync?: CrossTabSyncAdapter | false) {
    if (!config.userPoolId || !config.clientId) {
      throw sdkError('userPoolId and clientId are required', 'AuthUserPoolException', 'Pass both userPoolId and clientId in the CognitoAuth config.');
    }
    if (config.fetch !== undefined && typeof config.fetch !== 'function') {
      throw sdkError('fetch must be a function', 'ConfigurationException', "Pass a function with the same signature as fetch, for example (url, init) => fetch(url, { ...init, credentials: 'include' }).");
    }
    this.config = {
      ...config,
      userPoolId: config.userPoolId,
      clientId: config.clientId,
    };
    const region = config.region ?? getRegionFromUserPoolId(config.userPoolId);
    this.resolveRegionEndpoint = endpointResolver(region, config.endpoint, config.mrrConfig !== undefined);
    const primaryEndpoint = this.resolveRegionEndpoint(region);
    this.endpoint = primaryEndpoint;
    this.regionsByEndpoint.set(primaryEndpoint, region);
    if ((config as { clientSecret?: unknown }).clientSecret !== undefined) {
      throw sdkError("clientSecret needs the server entry: use createCognitoServerAuth from 'amazon-cognito-identity-js/server'", 'ConfigurationException', `Keep the secret on your server. ${SERVER_ENTRY_SUGGESTION}`);
    }
    if (isRequestCookieStore(storage)) {
      throw sdkError("CookieStorageAdapter needs the server entry: use createCognitoServerAuth from 'amazon-cognito-identity-js/server'", 'ConfigurationException', `${SERVER_ENTRY_SUGGESTION} Then pass the adapter to forRequest.`);
    }
    if (isRequestCookieStore(config.tokenStorage)) {
      throw sdkError('CookieStorageAdapter cannot be a shared tokenStorage: give it to forRequest once per request', 'ConfigurationException', FOR_REQUEST_SUGGESTION);
    }
    this.region = new RegionStrategy(region, config.mrrConfig);
    this.tracksLastAuthUser = storage === undefined;
    if (storage === undefined) {
      this.poolStorage = resolveStorage(config.tokenStorage);
      this.storage = createUserPoolStorage(this.poolStorage, config.clientId);
    } else {
      this.poolStorage = null;
      this.storage = storage;
    }
    if (!signInStateIsTabScoped) {
      const pendingStorage = storage ?? (this.poolStorage as StorageAdapter);
      const keyPrefix = storage === undefined ? `${AUTH_KEY_PREFIX}.${config.clientId}.` : '';
      this.pendingStore = requestPendingStore(pendingStorage, `${keyPrefix}signInState`);
      this.signUpStore = requestPendingStore(pendingStorage, `${keyPrefix}signUpState`);
    }
    this.crossTabSync = crossTabSync === false
      ? undefined
      : crossTabSync ?? defaultCrossTabSync(config.clientId);
    this.crossTabSync?.start((event) => { this.handleCrossTabEvent(event); });
  }

  /** Returns an instance that keeps one server request's session, and any pending sign-in step, in `storage`. */
  forRequest(storage: StorageAdapter): CognitoAuth {
    const auth = this.withStorage(storage);
    auth.pendingStore = requestPendingStore(storage, 'signInState');
    auth.autoSignInStore = requestPendingStore(storage, 'autoSignInState');
    auth.signUpStore = requestPendingStore(storage, 'signUpState');
    return auth;
  }

  private async settlePending<T>(work: () => Promise<T>): Promise<T> {
    let result: T;
    try {
      result = await work();
    } catch (err) {
      await this.pendingStore.flush().catch(() => undefined);
      await this.autoSignInStore?.flush().catch(() => undefined);
      await this.signUpStore.flush().catch(() => undefined);
      throw err;
    }
    const flushed = await Promise.allSettled([this.pendingStore.flush(), this.autoSignInStore?.flush(), this.signUpStore.flush()]);
    const failed = flushed.find((outcome): outcome is PromiseRejectedResult => outcome.status === 'rejected');
    if (failed) throw failed.reason;
    return result;
  }

  protected withStorage(storage: StorageAdapter): CognitoAuth {
    return new CognitoAuth(this.config, storage, false);
  }

  // Region routing (MRR)

  private async withEndpoint<T>(operation: MRROperation, run: (endpoint: string) => Promise<T>): Promise<T> {
    const region = await this.region.routeRegion(operation);
    try {
      return await run(this.endpointFor(region));
    } catch (err) {
      const statusCode = this.failoverStatus(operation, err);
      if (statusCode === undefined) throw err;
      const next = await this.region.failoverRegion(operation, region, statusCode);
      return this.retryOnce(() => run(this.endpointFor(next)), err);
    }
  }

  private endpointFor(region: string): string {
    if (region === this.region.primaryRegion) return this.endpoint;
    let endpoint = this.endpointsByRegion.get(region);
    if (endpoint === undefined) {
      endpoint = this.resolveRegionEndpoint(region);
      this.endpointsByRegion.set(region, endpoint);
      if (!this.regionsByEndpoint.has(endpoint)) this.regionsByEndpoint.set(endpoint, region);
    }
    return endpoint;
  }

  private regionOf(endpoint: string): string {
    if (endpoint === this.endpoint) return this.region.primaryRegion;
    return this.regionsByEndpoint.get(endpoint)
      ?? /^https:\/\/cognito-idp\.([^.]+)\./.exec(endpoint)?.[1]
      ?? this.region.primaryRegion;
  }

  private failoverStatus(operation: MRROperation, err: unknown): number | undefined {
    if (!this.region.covers(operation) || !(err instanceof CognitoAuthError)) return undefined;
    const statusCode = err.statusCode ?? 0;
    return statusCode >= 500 ? statusCode : undefined;
  }

  private async retryOnce<T>(run: () => Promise<T>, primaryError: unknown): Promise<T> {
    try {
      return await run();
    } catch (err) {
      if (err instanceof Error && (err as { cause?: unknown }).cause === undefined) {
        (err as { cause?: unknown }).cause = primaryError;
      }
      throw err;
    }
  }

  private get flowEndpoint(): string {
    return this.signInEndpoint ?? this.endpoint;
  }

  private async signInStartEndpoint(operation: MRROperation): Promise<string> {
    const region = (await this.takeRestartRegion()) ?? await this.region.routeRegion(operation);
    return this.endpointFor(region);
  }

  private async takeRestartRegion(): Promise<string | null> {
    let region = this.nextSignInRegion;
    this.nextSignInRegion = null;
    const raw = await this.pendingStore.get(this.signInStateKey);
    if (!raw) return region;
    try {
      const saved = JSON.parse(raw) as { kind?: unknown; restartRegion?: unknown; expiresAt?: unknown };
      if (saved.kind === 'restart' && isRegion(saved.restartRegion) && typeof saved.expiresAt === 'number' && Date.now() < saved.expiresAt) {
        region ??= saved.restartRegion;
      }
    } catch {
      return region;
    }
    return region;
  }

  private persistRestartRegion(region: string): void {
    try {
      this.pendingStore.set(this.signInStateKey, JSON.stringify({ kind: 'restart', restartRegion: region, expiresAt: Date.now() + SIGN_IN_STATE_TTL_MS }));
    } catch {
      signInStateKeys.delete(this.signInStateKey);
    }
  }

  private send<T>(operation: MRROperation, request: CognitoRequest, username?: string): Promise<T> {
    return this.withEndpoint(operation, (endpoint) => this.call<T>(endpoint, request, username));
  }

  private viaRegion<A extends unknown[], T>(
    operation: MRROperation,
    fn: (endpoint: RequestTarget, ...args: A) => Promise<T>,
    ...args: A
  ): Promise<T> {
    return this.withEndpoint(operation, (endpoint) => fn(this.requestTarget(endpoint), ...args));
  }

  private requestTarget(endpoint: string): RequestTarget {
    const fetch = this.config.fetch;
    return fetch ? { url: endpoint, fetch } : endpoint;
  }

  private async call<T>(endpoint: string, request: CognitoRequest, username?: string): Promise<T> {
    if (this.requestScopeRequired) {
      throw sdkError('Call forRequest(storage) for each request before using this server auth instance', 'ConfigurationException', FOR_REQUEST_SUGGESTION);
    }
    const withDevice = await this.withDeviceKey(request);
    try {
      return await this.signAndSend<T>(endpoint, withDevice, username);
    } catch (err) {
      if (withDevice === request || !isMissingDevice(err)) throw err;
      const params = (withDevice.body['AuthParameters'] ?? withDevice.body['ChallengeResponses']) as Record<string, string>;
      await this.forgetDevice([params['USERNAME'], this.pendingSignInDetails?.loginId], params['DEVICE_KEY']);
      return this.signAndSend<T>(endpoint, request, username);
    }
  }

  private async signAndSend<T>(endpoint: string, request: CognitoRequest, username: string | undefined): Promise<T> {
    return cognitoFetch<T>(this.requestTarget(endpoint), this.withUserContextData(await this.withSecretHash(request, username)));
  }

  private async withDeviceKey(request: CognitoRequest): Promise<CognitoRequest> {
    const { operation, body } = request;
    const field = operation === 'InitiateAuth' ? 'AuthParameters' : operation === 'RespondToAuthChallenge' ? 'ChallengeResponses' : null;
    if (field === null) return request;
    const params = body[field] as Record<string, string> | undefined;
    const sendsDeviceKey = operation === 'InitiateAuth'
      ? body['AuthFlow'] === 'USER_PASSWORD_AUTH' || (body['AuthFlow'] === 'CUSTOM_AUTH' && params?.['SRP_A'] === undefined)
      : DEVICE_KEY_CHALLENGES.has(body['ChallengeName'] as string);
    const username = params?.['USERNAME'];
    if (!sendsDeviceKey || !username || params?.['DEVICE_KEY']) return request;
    const device = await this.loadDevice(username);
    if (!device) return request;
    return { ...request, body: { ...body, [field]: { ...params, DEVICE_KEY: device.deviceKey } } };
  }

  private userContextData(username: string): ReturnType<typeof getUserContextData> {
    return getUserContextData(username, this.config.userPoolId, this.config.clientId);
  }

  private withUserContextData(request: CognitoRequest): CognitoRequest {
    if (!USER_CONTEXT_DATA_OPERATIONS.has(request.operation)) return request;
    const params = (request.body['AuthParameters'] ?? request.body['ChallengeResponses']) as Record<string, string> | undefined;
    const username = params?.['USERNAME'] ?? (request.body['Username'] as string | undefined);
    const userContextData = username === undefined ? undefined : this.userContextData(username);
    if (userContextData === undefined) return request;
    return { ...request, body: { ...request.body, UserContextData: userContextData } };
  }

  private async secretHashFor(username: string): Promise<string | undefined> {
    return this.secretHasher?.(username);
  }

  private async withSecretHash(request: CognitoRequest, username?: string): Promise<CognitoRequest> {
    const secretHash = this.secretHasher;
    if (!secretHash) return request;
    const body = { ...request.body };
    if (request.operation === 'InitiateAuth' || request.operation === 'RespondToAuthChallenge') {
      const field = request.operation === 'InitiateAuth' ? 'AuthParameters' : 'ChallengeResponses';
      const params = { ...(body[field] as Record<string, string> | undefined) };
      const user = username ?? params['USERNAME'];
      if (user) params['SECRET_HASH'] = await secretHash(user);
      body[field] = params;
    } else if (SECRET_HASH_OPERATIONS.has(request.operation)) {
      const user = username ?? (body['Username'] as string | undefined);
      if (user) body['SecretHash'] = await secretHash(user);
    }
    return { ...request, body };
  }

  // Sign In flow

  /** Starts a sign-in, with SRP unless `options.authFlowType` says otherwise. When `isSignedIn` is false, answer `nextStep` with `confirmSignIn`. */
  async signIn(input: SignInInput): Promise<SignInOutput> {
    this.clearAutoSignIn();
    await this.assertUserNotAuthenticated();
    return this.settlePending(async () =>
      this.signInStepFromError(async () => this.runSignIn('signIn', input, undefined, await this.signInStartEndpoint('signIn'))));
  }

  // an unconfirmed user or a required password reset should be a next step in the sign in flow, not an error
  private async signInStepFromError(work: () => Promise<SignInOutput>): Promise<SignInOutput> {
    try {
      return await work();
    } catch (err) {
      const name = (err as Error | undefined)?.name;
      const signInStep = name === 'UserNotConfirmedException' ? 'CONFIRM_SIGN_UP'
        : name === 'PasswordResetRequiredException' ? 'RESET_PASSWORD'
          : undefined;
      if (!signInStep) throw err;
      this.clearPendingChallenge();
      return { isSignedIn: false, nextStep: { signInStep } };
    }
  }

  private async assertUserNotAuthenticated(): Promise<void> {
    let user: AuthUser | undefined;
    try {
      user = await this.getCurrentUser();
    } catch {
      return;
    }
    if (user.userId && user.username) throw new UserAlreadyAuthenticatedException();
  }

  private async runSignIn(operation: MRROperation, input: SignInInput, session: string | undefined, endpoint: string): Promise<SignInOutput> {
    try {
      return await this.startSignIn(input, session, endpoint);
    } catch (err) {
      const statusCode = this.failoverStatus(operation, err);
      if (statusCode === undefined) throw err;
      const region = await this.region.failoverRegion(operation, this.regionOf(endpoint), statusCode);
      return this.retryOnce(() => this.startSignIn(input, undefined, this.endpointFor(region)), err);
    }
  }

  private async startSignIn(input: SignInInput, session: string | undefined, endpoint: string): Promise<SignInOutput> {
    this.clearPendingChallenge();
    this.signInEndpoint = endpoint;
    this.pendingUsername = input.username;
    const authFlow = input.options?.authFlowType ?? 'USER_SRP_AUTH';
    this.pendingSignInDetails = { loginId: input.username, authFlowType: authFlow };

    if (authFlow === 'USER_SRP_AUTH') {
      return this.signInWithSRP(input);
    }
    if (authFlow === 'CUSTOM_WITH_SRP') {
      return this.signInWithCustomSRP(input);
    }

    const wireAuthFlow = authFlow === 'CUSTOM_WITHOUT_SRP' ? 'CUSTOM_AUTH' : authFlow;

    const preferred = input.options?.preferredChallenge;

    if (
      (authFlow === 'USER_PASSWORD_AUTH' || (authFlow === 'USER_AUTH' && preferred === 'PASSWORD')) &&
      !input.password
    ) {
      throw sdkError('Password is required for this authentication flow', 'EmptySignInPassword', PASSWORD_SUGGESTION);
    }

    if (authFlow === 'USER_AUTH' && preferred === 'PASSWORD_SRP') {
      return this.signInWithSRP(input, { authFlow: 'USER_AUTH', extraParams: { PREFERRED_CHALLENGE: 'PASSWORD_SRP' } });
    }

    const response = await this.call<Record<string, unknown>>(this.flowEndpoint, {
      operation: 'InitiateAuth',
      body: {
        AuthFlow: wireAuthFlow,
        ClientId: this.config.clientId,
        AuthParameters: {
          USERNAME: input.username,
          ...(input.password && authFlow === 'USER_PASSWORD_AUTH' ? { PASSWORD: input.password } : {}),
          ...(authFlow === 'USER_AUTH' && preferred ? { PREFERRED_CHALLENGE: preferred } : {}),
          ...(authFlow === 'USER_AUTH' && preferred === 'PASSWORD' && input.password ? { PASSWORD: input.password } : {}),
        },
        ClientMetadata: input.options?.clientMetadata,
        ...(authFlow === 'USER_AUTH' && session ? { Session: session } : {}),
      },
    });

    if (response['AuthenticationResult']) {
      const result = response['AuthenticationResult'] as Record<string, unknown>;
      await this.storeTokens(result);
      this.clearPendingChallenge();
      return { isSignedIn: true, nextStep: { signInStep: 'DONE' } };
    }

    return this.handleChallenge(response, input.options?.clientMetadata);
  }

  /** Answers the `nextStep` that `signIn` returned, such as an MFA code, a new password or a chosen first factor. */
  async confirmSignIn(input: ConfirmSignInInput): Promise<SignInOutput> {
    return this.settlePending(() => this.signInStepFromError(() => this.confirmWithFailover(input)));
  }

  private async confirmWithFailover(input: ConfirmSignInInput): Promise<SignInOutput> {
    await this.loadPendingState();
    const failedRegion = this.regionOf(this.flowEndpoint);
    try {
      return await this.continueSignIn(input);
    } catch (err) {
      const statusCode = this.failoverStatus('confirmSignIn', err);
      if (statusCode === undefined) throw err;
      const restartRegion = await this.region.failoverRegion('confirmSignIn', failedRegion, statusCode);
      this.pendingSession = null;
      this.pendingUsername = null;
      this.pendingChallenge = null;
      this.pendingSignInDetails = null;
      this.signInEndpoint = null;
      this.nextSignInRegion = restartRegion;
      this.persistRestartRegion(restartRegion);
      const restart = new SignInRestartRequiredException();
      (restart as { cause?: unknown }).cause = err;
      throw restart;
    }
  }

  private async continueSignIn(input: ConfirmSignInInput): Promise<SignInOutput> {
    await this.loadPendingState();
    if (!this.pendingSession) throw sdkError('No pending sign-in challenge', 'SignInException', PENDING_SIGN_IN_SUGGESTION);

    const challengeName = this.pendingChallenge;
    if (!challengeName) throw sdkError('No pending challenge type', 'SignInException', PENDING_SIGN_IN_SUGGESTION);

    const challengeResponses: Record<string, string> = {
      USERNAME: this.requirePendingUsername(),
    };

    switch (challengeName) {
      case 'CUSTOM_CHALLENGE':
        challengeResponses['ANSWER'] = input.challengeResponse;
        break;
      case 'NEW_PASSWORD_REQUIRED':
        challengeResponses['NEW_PASSWORD'] = input.challengeResponse;
        for (const [name, value] of Object.entries(input.options?.userAttributes ?? {})) {
          challengeResponses[`userAttributes.${name}`] = value;
        }
        break;
      case 'SMS_MFA':
        challengeResponses['SMS_MFA_CODE'] = input.challengeResponse;
        break;
      case 'EMAIL_OTP':
        challengeResponses['EMAIL_OTP_CODE'] = input.challengeResponse;
        break;
      case 'SMS_OTP':
        challengeResponses['SMS_OTP_CODE'] = input.challengeResponse;
        break;
      case 'SOFTWARE_TOKEN_MFA':
        challengeResponses['SOFTWARE_TOKEN_MFA_CODE'] = input.challengeResponse;
        break;
      case 'SELECT_CHALLENGE':
        // first factor passwordless challenge
        if (input.challengeResponse === 'EMAIL_OTP' || input.challengeResponse === 'SMS_OTP' || input.challengeResponse === 'WEB_AUTHN') {
          challengeResponses['ANSWER'] = input.challengeResponse;
          break;
        }
        if (input.challengeResponse === 'PASSWORD') {
          this.pendingChallenge = 'SELECT_CHALLENGE_PASSWORD';
          this.persistPendingState();
          return { isSignedIn: false, nextStep: { signInStep: 'CONFIRM_SIGN_IN_WITH_PASSWORD' } };
        }
        if (input.challengeResponse === 'PASSWORD_SRP') {
          this.pendingChallenge = 'SELECT_CHALLENGE_PASSWORD_SRP';
          this.persistPendingState();
          return { isSignedIn: false, nextStep: { signInStep: 'CONFIRM_SIGN_IN_WITH_PASSWORD' } };
        }
        throw sdkError(`First-factor '${input.challengeResponse}' selection is not yet supported`, 'SignInException', "Answer with 'PASSWORD', 'PASSWORD_SRP', 'EMAIL_OTP', 'SMS_OTP' or 'WEB_AUTHN', whichever nextStep.availableFactors lists.");
      case 'SELECT_CHALLENGE_PASSWORD': {
        const response = await this.call<Record<string, unknown>>(this.flowEndpoint, {
          operation: 'RespondToAuthChallenge',
          body: {
            ChallengeName: 'SELECT_CHALLENGE',
            ClientId: this.config.clientId,
            Session: this.pendingSession,
            ChallengeResponses: {
              USERNAME: this.requirePendingUsername(),
              ANSWER: 'PASSWORD',
              PASSWORD: input.challengeResponse,
            },
            ClientMetadata: input.options?.clientMetadata,
          },
        });
        if (response['AuthenticationResult']) {
          const result = response['AuthenticationResult'] as Record<string, unknown>;
          await this.storeTokens(result);
          this.clearPendingChallenge();
          return { isSignedIn: true, nextStep: { signInStep: 'DONE' } };
        }
        return this.handleChallenge(response, input.options?.clientMetadata);
      }
      case 'SELECT_CHALLENGE_PASSWORD_SRP': {
        const poolName = this.config.userPoolId.split('_')[1];
        const helper = new AuthenticationHelper(poolName);
        const largeA = await helper.getLargeAValue();
        const response = await this.call<Record<string, unknown>>(this.flowEndpoint, {
          operation: 'RespondToAuthChallenge',
          body: {
            ChallengeName: 'SELECT_CHALLENGE',
            ClientId: this.config.clientId,
            Session: this.pendingSession,
            ChallengeResponses: {
              USERNAME: this.requirePendingUsername(),
              ANSWER: 'PASSWORD_SRP',
              SRP_A: largeA.toString(16),
            },
            ClientMetadata: input.options?.clientMetadata,
          },
        });
        if (response['ChallengeName'] !== 'PASSWORD_VERIFIER') {
          return this.handleChallenge(response, input.options?.clientMetadata);
        }
        const respondResponse = await this.respondToPasswordVerifier(
          helper,
          response['ChallengeParameters'] as Record<string, string>,
          input.challengeResponse,
          input.options?.clientMetadata,
          response['Session'] as string | undefined,
        );
        if (respondResponse['AuthenticationResult']) {
          const result = respondResponse['AuthenticationResult'] as Record<string, unknown>;
          await this.storeTokens(result);
          this.clearPendingChallenge();
          return { isSignedIn: true, nextStep: { signInStep: 'DONE' } };
        }
        return this.handleChallenge(respondResponse, input.options?.clientMetadata);
      }
      case 'SELECT_MFA_TYPE': {
        const toCognito: Record<string, string> = {
          SMS: 'SMS_MFA',
          TOTP: 'SOFTWARE_TOKEN_MFA',
          EMAIL: 'EMAIL_OTP',
        };
        challengeResponses['ANSWER'] = toCognito[input.challengeResponse] ?? input.challengeResponse;
        break;
      }
      case 'MFA_SETUP': {
        // user selected MFA challenge
        if (input.challengeResponse === 'TOTP') return this.startTotpSetup();
        if (input.challengeResponse === 'EMAIL') return this.startEmailSetup();
        throw sdkError(`MFA setup type ${input.challengeResponse} not yet supported`, 'SignInException', "Answer with 'TOTP' or 'EMAIL', whichever nextStep.allowedMFATypes lists.");
      }
      case 'TOTP_SETUP': {
        const response = await this.call<Record<string, unknown>>(this.flowEndpoint, {
          operation: 'VerifySoftwareToken',
          body: {
            Session: this.pendingSession,
            UserCode: input.challengeResponse,
            FriendlyDeviceName: input.options?.friendlyDeviceName,
          },
        });
        if (response['Status'] !== 'SUCCESS') {
          throw new CodeMismatchException('TOTP code verification failed');
        }
        this.pendingSession = (response['Session'] as string) ?? this.pendingSession;

        // after verify, Cognito may return tokens or another challenge
        const rtacResponse = await this.call<Record<string, unknown>>(this.flowEndpoint, {
          operation: 'RespondToAuthChallenge',
          body: {
            ChallengeName: 'MFA_SETUP',
            ClientId: this.config.clientId,
            Session: this.pendingSession,
            ChallengeResponses: {
              USERNAME: this.requirePendingUsername(),
            },
            ClientMetadata: input.options?.clientMetadata,
          },
        });

        if (rtacResponse['AuthenticationResult']) {
          const result = rtacResponse['AuthenticationResult'] as Record<string, unknown>;
          await this.storeTokens(result);
          this.clearPendingChallenge();
          return { isSignedIn: true, nextStep: { signInStep: 'DONE' } };
        }
        return this.handleChallenge(rtacResponse, input.options?.clientMetadata);
      }
      case 'EMAIL_SETUP': {
        // user submitted their email address to register it for email MFA.
        const response = await this.call<Record<string, unknown>>(this.flowEndpoint, {
          operation: 'RespondToAuthChallenge',
          body: {
            ChallengeName: 'MFA_SETUP',
            ClientId: this.config.clientId,
            Session: this.pendingSession,
            ChallengeResponses: {
              USERNAME: this.requirePendingUsername(),
              EMAIL: input.challengeResponse,
            },
            ClientMetadata: input.options?.clientMetadata,
          },
        });
        if (response['AuthenticationResult']) {
          const result = response['AuthenticationResult'] as Record<string, unknown>;
          await this.storeTokens(result);
          this.clearPendingChallenge();
          return { isSignedIn: true, nextStep: { signInStep: 'DONE' } };
        }
        return this.handleChallenge(response, input.options?.clientMetadata);
      }
      default:
        throw new CognitoAuthError(`Challenge type ${challengeName} not yet supported in confirmSignIn`, 'SignInException');
    }

    const response = await this.call<Record<string, unknown>>(this.flowEndpoint, {
      operation: 'RespondToAuthChallenge',
      body: {
        ChallengeName: challengeName,
        ClientId: this.config.clientId,
        Session: this.pendingSession,
        ChallengeResponses: challengeResponses,
        ClientMetadata: input.options?.clientMetadata,
      },
    });

    if (response['AuthenticationResult']) {
      const result = response['AuthenticationResult'] as Record<string, unknown>;
      await this.storeTokens(result);
      this.clearPendingChallenge();
      return { isSignedIn: true, nextStep: { signInStep: 'DONE' } };
    }

    return this.handleChallenge(response, input.options?.clientMetadata);
  }

  /** Creates a user. With `options.autoSignIn`, call `autoSignIn` once `confirmSignUp` returns `COMPLETE_AUTO_SIGN_IN`. */
  async signUp(input: SignUpInput): Promise<SignUpOutput> {
    return this.settlePending(() => this.runSignUp(input));
  }

  private async runSignUp(input: SignUpInput): Promise<SignUpOutput> {
    const attributes = input.options?.userAttributes
      ? Object.entries(input.options.userAttributes).map(([Name, Value]) => ({ Name, Value }))
      : [];

    let signUpEndpoint = this.endpoint;
    const response = await this.withEndpoint('signUp', (endpoint) => {
      signUpEndpoint = endpoint;
      return this.call<Record<string, unknown>>(endpoint, {
        operation: 'SignUp',
        body: {
          ClientId: this.config.clientId,
          Username: input.username,
          Password: input.password,
          UserAttributes: attributes,
          ValidationData: input.options?.validationData
            ? Object.entries(input.options.validationData).map(([Name, Value]) => ({ Name, Value }))
            : undefined,
          ClientMetadata: input.options?.clientMetadata,
        },
      });
    });

    this.saveSignUpSession(input.username, response['Session']);
    this.resetAutoSignIn();
    const autoSignIn = input.options?.autoSignIn;
    if (autoSignIn) {
      const options = typeof autoSignIn === 'boolean' ? undefined : autoSignIn;
      this.autoSignInInput = {
        username: input.username,
        ...(options?.authFlowType === 'CUSTOM_WITHOUT_SRP' ? {} : { password: input.password }),
        ...(options ? { options } : {}),
      };
      this.autoSignInSession = (response['Session'] as string | undefined) ?? null;
      this.autoSignInEndpoint = signUpEndpoint;
    }

    const confirmed = response['UserConfirmed'] === true;
    if (confirmed) {
      this.autoSignInReady = this.autoSignInInput !== null;
      const step = this.autoSignInInput ? 'COMPLETE_AUTO_SIGN_IN' : 'DONE';
      if (this.autoSignInInput) {
        this.startAutoSignInTimer();
      }
      this.saveAutoSignIn();
      return { isSignUpComplete: true, userId: response['UserSub'] as string, nextStep: { signUpStep: step } };
    }

    if (this.autoSignInInput) {
      this.startAutoSignInTimer();
    }
    this.saveAutoSignIn();

    return {
      isSignUpComplete: false,
      userId: response['UserSub'] as string,
      nextStep: {
        signUpStep: 'CONFIRM_SIGN_UP',
        codeDeliveryDetails: parseCodeDelivery(response['CodeDeliveryDetails']),
      },
    };
  }

  /** Confirms a new user with the code Cognito sent them. */
  async confirmSignUp(input: ConfirmSignUpInput): Promise<SignUpOutput> {
    return this.settlePending(() => this.runConfirmSignUp(input));
  }

  private async runConfirmSignUp(input: ConfirmSignUpInput): Promise<SignUpOutput> {
    if (!this.autoSignInInput) await this.loadAutoSignIn();
    const signUpSession = await this.loadSignUpSession(input.username);
    let confirmEndpoint = this.endpoint;
    const response = await this.withEndpoint('confirmSignUp', (endpoint) => {
      confirmEndpoint = endpoint;
      return this.call<Record<string, unknown>>(endpoint, {
        operation: 'ConfirmSignUp',
        body: {
          ClientId: this.config.clientId,
          Username: input.username,
          ConfirmationCode: input.confirmationCode,
          ForceAliasCreation: input.options?.forceAliasCreation ?? false,
          ClientMetadata: input.options?.clientMetadata,
          Session: signUpSession,
        },
      });
    });
    if (signUpSession) this.signUpStore.remove(this.signUpStateKey);

    if (!this.autoSignInInput || this.autoSignInInput.username !== input.username) {
      this.clearAutoSignIn();
      return { isSignUpComplete: true, nextStep: { signUpStep: 'DONE' } };
    }
    this.autoSignInSession = (response['Session'] as string | undefined) ?? null;
    this.autoSignInEndpoint = confirmEndpoint;
    this.autoSignInReady = true;
    if (this.autoSignInSaved) this.saveAutoSignIn();
    return { isSignUpComplete: true, nextStep: { signUpStep: 'COMPLETE_AUTO_SIGN_IN' } };
  }

  /** Sends the sign-up confirmation code again. */
  async resendSignUpCode(input: ResendSignUpCodeInput): Promise<CodeDeliveryDetails> {
    const response = await this.send<Record<string, unknown>>('resendSignUpCode', {
      operation: 'ResendConfirmationCode',
      body: {
        ClientId: this.config.clientId,
        Username: input.username,
        ClientMetadata: input.options?.clientMetadata,
      },
    });

    return parseCodeDelivery(response['CodeDeliveryDetails']);
  }

  /** Signs in the user that `signUp` created with `options.autoSignIn`, after `confirmSignUp` returns `COMPLETE_AUTO_SIGN_IN`. */
  async autoSignIn(): Promise<SignInOutput> {
    if (this.autoSignInInFlight) return this.autoSignInInFlight;
    if (!this.autoSignInInput) await this.loadAutoSignIn();
    if (this.autoSignInInFlight) return this.autoSignInInFlight;
    if (!this.autoSignInInput || !this.autoSignInReady) {
      await this.autoSignInStore?.flush().catch(() => undefined);
      throw new AutoSignInException();
    }
    const input = this.autoSignInInput;
    const session = this.autoSignInSession ?? undefined;
    const endpoint = this.autoSignInEndpoint ?? this.endpoint;
    this.clearAutoSignIn();
    this.autoSignInInFlight = (async () => {
      await this.assertUserNotAuthenticated();
      return this.settlePending(() => this.runSignIn('autoSignIn', input, session, endpoint));
    })().finally(() => {
      this.autoSignInInFlight = null;
    });
    return this.autoSignInInFlight;
  }

  private startAutoSignInTimer(): void {
    const timer = setTimeout(() => {
      this.clearAutoSignIn();
    }, AUTO_SIGN_IN_TTL_MS);
    (timer as { unref?: () => void }).unref?.();
    this.autoSignInTimer = timer;
  }

  private clearAutoSignIn(): void {
    this.resetAutoSignIn();
    this.autoSignInStore?.remove(AUTO_SIGN_IN_STATE_KEY);
    this.autoSignInSaved = false;
  }

  private saveAutoSignIn(): void {
    const input = this.autoSignInInput;
    if (this.autoSignInStore && input && resumesWithSession(input.options)) {
      this.autoSignInStore.set(AUTO_SIGN_IN_STATE_KEY, JSON.stringify({
        username: input.username,
        options: input.options,
        session: this.autoSignInSession,
        region: this.autoSignInEndpoint ? this.regionOf(this.autoSignInEndpoint) : null,
        ready: this.autoSignInReady,
        expiresAt: Date.now() + AUTO_SIGN_IN_TTL_MS,
      }));
      this.autoSignInSaved = true;
    } else {
      this.autoSignInStore?.remove(AUTO_SIGN_IN_STATE_KEY);
      this.autoSignInSaved = false;
    }
  }

  private async loadAutoSignIn(): Promise<void> {
    const raw = await this.autoSignInStore?.get(AUTO_SIGN_IN_STATE_KEY);
    if (!raw) return;
    this.autoSignInSaved = true;
    try {
      const saved = JSON.parse(raw) as {
        username?: unknown;
        options?: SignInInput['options'];
        session?: unknown;
        region?: unknown;
        ready?: unknown;
        expiresAt?: unknown;
      };
      if (typeof saved.username !== 'string' || typeof saved.expiresAt !== 'number' || Date.now() >= saved.expiresAt || !resumesWithSession(saved.options)) {
        this.clearAutoSignIn();
        return;
      }
      this.autoSignInInput = { username: saved.username, options: saved.options };
      this.autoSignInSession = typeof saved.session === 'string' ? saved.session : null;
      this.autoSignInEndpoint = isRegion(saved.region) ? this.endpointFor(saved.region) : null;
      this.autoSignInReady = saved.ready === true;
    } catch {
      this.clearAutoSignIn();
    }
  }

  private get signUpStateKey(): string {
    return `CognitoSignUpState.${this.config.clientId}`;
  }

  private saveSignUpSession(username: string, session: unknown): void {
    if (typeof session === 'string' && session) {
      this.signUpStore.set(this.signUpStateKey, JSON.stringify({ username, session, expiresAt: Date.now() + SIGN_UP_SESSION_TTL_MS }));
    } else {
      this.signUpStore.remove(this.signUpStateKey);
    }
  }

  private async loadSignUpSession(username: string): Promise<string | undefined> {
    const raw = await this.signUpStore.get(this.signUpStateKey);
    if (!raw) return undefined;
    try {
      const saved = JSON.parse(raw) as { username?: unknown; session?: unknown; expiresAt?: unknown };
      if (typeof saved.expiresAt !== 'number' || Date.now() >= saved.expiresAt || typeof saved.session !== 'string') {
        this.signUpStore.remove(this.signUpStateKey);
        return undefined;
      }
      return saved.username === username ? saved.session : undefined;
    } catch {
      this.signUpStore.remove(this.signUpStateKey);
      return undefined;
    }
  }

  private resetAutoSignIn(): void {
    if (this.autoSignInTimer) clearTimeout(this.autoSignInTimer);
    this.autoSignInTimer = null;
    this.autoSignInInput = null;
    this.autoSignInSession = null;
    this.autoSignInEndpoint = null;
    this.autoSignInReady = false;
  }

  // session and user methods
  /** Returns the signed-in user's username, user ID and sign-in details from the stored ID token. */
  async getCurrentUser(): Promise<AuthUser> {
    const { tokens } = await this.fetchAuthSession({ forceRefresh: false });
    assertAuthTokens(tokens);
    return toAuthUser(tokens.idToken?.payload, await this.storedSignInDetails());
  }

  private async storedSignInDetails(): Promise<CognitoAuthSignInDetails | undefined> {
    try {
      const raw = await this.storage.getItem('signInDetails');
      if (!raw) return undefined;
      const parsed = JSON.parse(raw) as unknown;
      return parsed !== null && typeof parsed === 'object' ? parsed as CognitoAuthSignInDetails : undefined;
    } catch {
      return undefined;
    }
  }

  private async storedUser(): Promise<AuthUser> {
    let payload: JwtPayload | undefined;
    try {
      const idToken = await this.storage.getItem('idToken');
      payload = idToken ? decodeJWT(idToken).payload : undefined;
    } catch {
      payload = undefined;
    }
    return toAuthUser(payload, await this.storedSignInDetails());
  }

  // Password methods

  /** Sends the user a code to reset a forgotten password. */
  async resetPassword(input: ResetPasswordInput): Promise<ResetPasswordOutput> {
    return this.viaRegion('resetPassword', resetPassword, this.config.clientId, input, await this.secretHashFor(input.username), this.userContextData(input.username));
  }

  /** Sets a new password with the code from `resetPassword`. */
  async confirmResetPassword(input: ConfirmResetPasswordInput): Promise<void> {
    return this.viaRegion('confirmResetPassword', confirmResetPassword, this.config.clientId, input, await this.secretHashFor(input.username), this.userContextData(input.username));
  }

  /** Changes the signed-in user's password. */
  async updatePassword(input: UpdatePasswordInput): Promise<void> {
    return this.viaRegion('updatePassword', updatePassword, await this.requireAccessToken(), input);
  }

  // Account methods

  /** Deletes the signed-in user's account and ends the session, in other tabs too. */
  async deleteUser(): Promise<void> {
    const accessToken = await this.requireAccessToken();
    const user = await this.storedUser();
    const lastAuthUser = this.tracksLastAuthUser ? await this.storage.getItem('LastAuthUser') : null;
    const at = Date.now();
    await this.runSignOut(async () => {
      await this.viaRegion('deleteUser', deleteUser, accessToken);
      await this.clearStoredTokens();
    });
    await this.forgetDevice([lastAuthUser ?? undefined, user.username, user.signInDetails?.loginId], undefined);
    this.announceSignOut(accessToken, at, true);
  }

  /** Ends the session here and in other tabs, and revokes the refresh token when the session is revocable. `{ global: true }` signs the user out of every device. */
  async signOut(input?: SignOutInput): Promise<void> {
    const accessToken = await this.storage.getItem('accessToken');
    const refreshToken = await this.storage.getItem('refreshToken');
    const at = Date.now();
    let revoke = !input?.global;
    await this.runSignOut(async () => {
      if (input?.global) {
        try {
          if (!accessToken) throw new UserUnAuthenticatedException();
          await this.viaRegion('signOut', globalSignOut, accessToken);
        } catch {
          revoke = true;
        }
      }
      await this.clearStoredTokens();
    });
    this.announceSignOut(accessToken, at, !revoke);
    if (revoke) await this.revokeRefreshToken(accessToken, refreshToken);
  }

  private announceSignOut(accessToken: string | null, at: number, global: boolean): void {
    this.crossTabSync?.broadcast(this.signOutEvent(accessToken, at, global));
    this.emit({ event: 'signedOut' });
  }

  private async revokeRefreshToken(accessToken: string | null, refreshToken: string | null): Promise<void> {
    if (!refreshToken || !isRevocable(accessToken)) return;
    try {
      const clientSecret = await this.clientSecret?.();
      await this.withEndpoint('signOut', (endpoint) => cognitoFetchOnce(this.requestTarget(endpoint), {
        operation: 'RevokeToken',
        body: {
          Token: refreshToken,
          ClientId: this.config.clientId,
          ...(clientSecret ? { ClientSecret: clientSecret } : {}),
        },
      }));
    } catch {
      return;
    }
  }

  // Attribute methods

  /** Returns the signed-in user's attributes, such as `{ email: 'alice@example.com', email_verified: 'true' }`. */
  async fetchUserAttributes(): Promise<FetchUserAttributesOutput> {
    return this.viaRegion('fetchUserAttributes', fetchUserAttributes, await this.requireAccessToken());
  }

  /** Updates one attribute. `nextStep` says whether Cognito sent a code to verify it. */
  async updateUserAttribute(input: UpdateUserAttributeInput): Promise<UpdateUserAttributeOutput> {
    return this.viaRegion('updateUserAttribute', updateUserAttribute, await this.requireAccessToken(), input);
  }

  /** Updates several attributes. Each result says whether Cognito sent a code to verify it. */
  async updateUserAttributes(input: UpdateUserAttributesInput): Promise<UpdateUserAttributesOutput> {
    return this.viaRegion('updateUserAttributes', updateUserAttributes, await this.requireAccessToken(), input);
  }

  /** Deletes the named attributes. */
  async deleteUserAttributes(input: DeleteUserAttributesInput): Promise<void> {
    return this.viaRegion('deleteUserAttributes', deleteUserAttributes, await this.requireAccessToken(), input);
  }

  /** Sends a code to verify an attribute such as `email`. */
  async sendUserAttributeVerificationCode(input: SendUserAttributeVerificationCodeInput): Promise<CodeDeliveryDetails> {
    return this.viaRegion('sendUserAttributeVerificationCode', sendUserAttributeVerificationCode, await this.requireAccessToken(), input);
  }

  /** Verifies an attribute with the code Cognito sent. */
  async confirmUserAttribute(input: ConfirmUserAttributeInput): Promise<void> {
    return this.viaRegion('confirmUserAttribute', confirmUserAttribute, await this.requireAccessToken(), input);
  }

  // MFA methods

  /** Returns the MFA methods the user has turned on and the preferred one, or `{}` when there are none. */
  async fetchMFAPreference(): Promise<FetchMFAPreferenceOutput> {
    return this.viaRegion('fetchMFAPreference', fetchMFAPreference, await this.requireAccessToken());
  }

  /** Sets each MFA method to `'PREFERRED'`, `'ENABLED'`, `'NOT_PREFERRED'` or `'DISABLED'`. Methods left out don't change. */
  async updateMFAPreference(input: UpdateMFAPreferenceInput): Promise<void> {
    return this.viaRegion('updateMFAPreference', updateMFAPreference, await this.requireAccessToken(), input);
  }

  /** Starts adding an authenticator app. Show `getSetupUri(appName)` as a QR code, then call `verifyTOTPSetup`. */
  async setUpTOTP(): Promise<TOTPSetupDetails> {
    const { tokens } = await this.fetchAuthSession({ forceRefresh: false });
    assertAuthTokens(tokens);
    const username = tokens.idToken?.payload['cognito:username'];
    return this.viaRegion('setUpTOTP', setUpTOTP, tokens.accessToken.toString(), typeof username === 'string' ? username : undefined);
  }

  /** Finishes adding an authenticator app with a code from it. */
  async verifyTOTPSetup(input: VerifyTOTPSetupInput): Promise<void> {
    return this.viaRegion('verifyTOTPSetup', verifyTOTPSetup, await this.requireAccessToken(), input);
  }

  // WebAuthn methods

  /** Registers a passkey for the signed-in user. Needs a browser in a secure context, and the device prompts the user. */
  async associateWebAuthnCredential(): Promise<void> {
    return this.viaRegion('associateWebAuthnCredential', associateWebAuthnCredential, await this.requireAccessToken());
  }

  /** Lists the signed-in user's passkeys. */
  async listWebAuthnCredentials(input?: ListWebAuthnCredentialsInput): Promise<ListWebAuthnCredentialsOutput> {
    return this.viaRegion('listWebAuthnCredentials', listWebAuthnCredentials, await this.requireAccessToken(), input);
  }

  /** Deletes one of the signed-in user's passkeys. */
  async deleteWebAuthnCredential(input: DeleteWebAuthnCredentialInput): Promise<void> {
    return this.viaRegion('deleteWebAuthnCredential', deleteWebAuthnCredential, await this.requireAccessToken(), input);
  }

  // Session methods

  /** Closes the cross-tab channel, removes listeners and cancels a pending auto sign-in. Call it when the instance is no longer used. */
  dispose(): void {
    this.crossTabSync?.stop();
    this.listeners.clear();
    if (this.autoSignInTimer) {
      clearTimeout(this.autoSignInTimer);
      this.autoSignInTimer = null;
    }
  }

  /** Calls `listener` on `signedIn`, `signedOut`, `tokenRefresh` and `tokenRefresh_failure`. Returns a function that unsubscribes. */
  listen(listener: (payload: AuthEvent) => void): () => void {
    this.listeners.add(listener);
    return () => { this.listeners.delete(listener); };
  }

  private emit(payload: AuthEvent): void {
    for (const listener of this.listeners) {
      try {
        listener(payload);
      } catch {
        continue;
      }
    }
  }

  private handleCrossTabEvent(event: TokenEvent): void {
    if (event.clientId !== this.config.clientId) return;
    if (event.type !== 'SIGN_OUT') {
      this.crossTabQueue = this.crossTabQueue.then(() => this.applyCrossTabEvent(event)).catch(() => undefined);
      return;
    }
    this.signOutDepth += 1;
    const refresh: RefreshSnapshot = {
      inFlight: this.refreshInFlight,
      fromStamp: this.refreshStamp,
      startedAt: this.refreshStartedAt,
      last: this.lastRefresh,
    };
    const known = !event.stamp || (refresh.inFlight !== null && refresh.fromStamp === event.stamp);
    if (known) this.endSession();
    const claim: Promise<SignOutClaim | null> = known
      ? Promise.resolve({ extraStamps: [], revived: null })
      : this.claimSignOut(event, refresh);
    this.crossTabQueue = this.crossTabQueue
      .then(async () => {
        const claimed = await claim;
        if (!claimed) return;
        let applying = false;
        try {
          const extraStamps = [...claimed.extraStamps];
          if (claimed.revived) {
            try {
              await this.removeIfUnchanged(claimed.revived.written);
              this.crossTabSync?.broadcast({ type: 'SIGN_OUT', clientId: this.config.clientId, stamp: claimed.revived.stamp, sub: event.sub, at: event.at });
            } catch {
              if (claimed.revived.stamp) extraStamps.push(claimed.revived.stamp);
            }
          }
          await refresh.inFlight?.catch(() => undefined);
          applying = true;
          await this.applyCrossTabEvent(event, extraStamps);
        } finally {
          if (!applying) this.signOutDepth -= 1;
        }
      })
      .catch(() => undefined);
  }

  private async claimSignOut(event: TokenEvent, refresh: RefreshSnapshot): Promise<SignOutClaim | null> {
    const { stamp: signedOutStamp, sub, at } = event;
    try {
      const token = await this.storage.getItem('accessToken');
      const stamp = tokenStamp(token);
      const sameUser = sub !== undefined && tokenSub(token) === sub;
      const overlaps = refresh.inFlight !== null && sameUser && spans(refresh.startedAt, Infinity, at);
      const revived = revivedRefresh(refresh.last, stamp, event, sameUser);
      const revokedEverywhere = event.global === true && sameUser && at !== undefined
        && issuedAtOrBefore(token, at + (await this.storedClockDriftMs()));
      const ours = stamp === undefined || stamp === signedOutStamp || overlaps || revived !== null || revokedEverywhere;
      if (!ours) {
        this.signOutDepth -= 1;
        return null;
      }
      this.endSession();
      const extraStamps = overlaps && refresh.fromStamp ? [refresh.fromStamp] : [];
      if (revokedEverywhere && stamp !== undefined) extraStamps.push(stamp);
      return { extraStamps, revived };
    } catch {
      this.endSession();
      return { extraStamps: [], revived: null };
    }
  }

  private async applyCrossTabEvent(event: TokenEvent, extraStamps: string[] = []): Promise<void> {
    if (event.type !== 'SIGN_OUT') {
      if (!event.stamp || (await this.waitForStorage((stamp) => stamp === event.stamp))) {
        this.emit(event.type === 'SIGN_IN' ? { event: 'signedIn', data: await this.storedUser() } : { event: 'tokenRefresh' });
      }
      return;
    }
    let signedOut = false;
    try {
      if (event.stamp) {
        const doomed = new Set([event.stamp, ...extraStamps]);
        const gone = await this.waitForStorage((stamp) => stamp === undefined || !doomed.has(stamp));
        if (!gone) {
          const stamp = await this.storedTokenStamp();
          if (stamp !== undefined && doomed.has(stamp)) await this.clearStoredTokens();
        }
      }
      signedOut = (await this.storedTokenStamp()) === undefined;
      if (signedOut) {
        this.pendingSession = null;
        this.pendingUsername = null;
        this.pendingSignInDetails = null;
        this.clearAutoSignIn();
      }
    } finally {
      this.signOutDepth -= 1;
    }
    if (signedOut) this.emit({ event: 'signedOut' });
  }

  private signOutEvent(accessToken: string | null, at: number, global: boolean): TokenEvent {
    return {
      type: 'SIGN_OUT',
      clientId: this.config.clientId,
      stamp: tokenStamp(accessToken),
      sub: tokenSub(accessToken),
      at,
      ...(global ? { global: true } : {}),
    };
  }

  private async storedClockDriftMs(): Promise<number> {
    if ((await this.storage.getItem('clockDriftUnit')) !== CLOCK_DRIFT_UNIT) return 0;
    return Number.parseInt((await this.storage.getItem('clockDrift')) ?? '0', 10) || 0;
  }

  private async storedTokenStamp(): Promise<string | undefined> {
    return tokenStamp(await this.storage.getItem('accessToken'));
  }

  private async waitForStorage(matches: (stamp: string | undefined) => boolean): Promise<boolean> {
    const deadline = Date.now() + CROSS_TAB_WAIT_MS;
    let delay = 10;
    for (;;) {
      if (matches(await this.storedTokenStamp())) return true;
      const remaining = deadline - Date.now();
      if (remaining <= 0) return false;
      await sleep(Math.min(delay, remaining));
      delay = Math.min(delay * 2, 200);
    }
  }

  /** Returns the current tokens, refreshing them first when they are close to expiring. `tokens` is undefined when there is no session. */
  async fetchAuthSession(options: FetchAuthSessionOptions = {}): Promise<AuthSession> {
    const tokens = await this.getTokens(options);
    return { tokens, userSub: tokens?.accessToken.payload.sub };
  }

  private async getTokens(options: FetchAuthSessionOptions): Promise<AuthTokens | undefined> {
    if (this.signOutDepth > 0) return undefined;
    const accessToken = await this.storage.getItem('accessToken');
    if (!accessToken) return undefined;
    const idToken = await this.storage.getItem('idToken');
    const refreshToken = await this.storage.getItem('refreshToken');

    let tokens: AuthTokens;
    try {
      tokens = { accessToken: decodeJWT(accessToken), idToken: idToken ? decodeJWT(idToken) : undefined };
    } catch {
      return undefined;
    }
    const storedDrift = Number.parseInt((await this.storage.getItem('clockDrift')) ?? '0', 10) || 0;
    const driftInMs = (await this.storage.getItem('clockDriftUnit')) === CLOCK_DRIFT_UNIT;
    const clockDrift = driftInMs ? storedDrift : 0;
    const unknownDrift = !driftInMs && storedDrift !== 0;
    const threshold = Math.max((this.config.tokenRefreshThreshold ?? 60) * 1000, EXPIRY_TOLERANCE_MS);
    const expiresWithin = (token: AuthTokens['idToken'], window: number): boolean =>
      token !== undefined && Date.now() + clockDrift + window > (token.payload.exp ?? 0) * 1000;
    const expired = expiresWithin(tokens.accessToken, EXPIRY_TOLERANCE_MS) || expiresWithin(tokens.idToken, EXPIRY_TOLERANCE_MS);
    const due = options.forceRefresh === true
      || (unknownDrift && refreshToken !== null)
      || expiresWithin(tokens.accessToken, threshold)
      || expiresWithin(tokens.idToken, threshold);

    if (!due) return tokens;
    if (!refreshToken && !expired && options.forceRefresh !== true) return tokens;
    if (this.signOutDepth > 0) return undefined;

    const generation = this.sessionGeneration;
    const attempt = refreshToken
      ? this.refreshTokensSingleFlight(refreshToken, tokenStamp(accessToken), options.clientMetadata)
      : Promise.reject(new UserUnAuthenticatedException());
    try {
      const refreshed = await attempt;
      return { accessToken: decodeJWT(refreshed.accessToken), idToken: refreshed.idToken ? decodeJWT(refreshed.idToken) : undefined };
    } catch (err) {
      if (err instanceof RefreshDiscardedError) {
        const current = await this.storage.getItem('refreshToken');
        if (this.signOutDepth > 0 || !current || current === refreshToken) return undefined;
        return this.getTokens({ ...options, forceRefresh: false });
      }
      const authenticationError = isAuthenticationError(err);
      const replaced = authenticationError && refreshToken !== null
        && !(await this.clearRejectedSession({ accessToken, idToken, refreshToken }, generation));
      if (replaced && this.signOutDepth === 0) {
        const current = await this.storage.getItem('refreshToken');
        if (current !== null && current !== refreshToken) return this.getTokens({ ...options, forceRefresh: false });
      }
      if (!this.reportedRefreshFailures.has(attempt)) {
        this.reportedRefreshFailures.add(attempt);
        this.emit({ event: 'tokenRefresh_failure', data: { error: err instanceof Error ? err : new Error(String(err)) } });
      }
      if (authenticationError && (err as Error).name.startsWith('NotAuthorizedException')) return undefined;
      if (!authenticationError && refreshToken && !expired && !options.forceRefresh && this.config.refreshStrategy !== 'strict') {
        return tokens;
      }
      throw err;
    }
  }

  private async clearRejectedSession(
    rejected: { accessToken: string; idToken: string | null; refreshToken: string },
    generation: number,
  ): Promise<boolean> {
    if (generation !== this.sessionGeneration) return false;
    const at = Date.now();
    let cleared = false;
    try {
      await this.runSignOut(async () => {
        const lastAuthUser = this.tracksLastAuthUser ? await this.storage.getItem('LastAuthUser') : null;
        const refreshTokenIsOurs = async (): Promise<boolean> =>
          (await this.storage.getItem('refreshToken')) === rejected.refreshToken;
        for (const [key, value] of [['accessToken', rejected.accessToken], ['idToken', rejected.idToken]] as const) {
          if (!(await refreshTokenIsOurs())) return;
          const current = await this.storage.getItem(key);
          if (current !== null && current !== value) return;
          if (current !== null) await this.storage.removeItem(key);
        }
        if (!(await refreshTokenIsOurs())) return;
        await this.storage.removeItem('refreshToken');
        const stillRejected = async (): Promise<boolean> =>
          (await this.storage.getItem('refreshToken')) === null
          && (await this.storage.getItem('accessToken')) === null
          && (!this.tracksLastAuthUser || (await this.storage.getItem('LastAuthUser')) === lastAuthUser);
        for (const key of ['clockDrift', 'clockDriftUnit', 'signInDetails']) {
          if (!(await stillRejected())) return;
          await this.storage.removeItem(key);
        }
        if (this.tracksLastAuthUser && lastAuthUser !== null && (await stillRejected())) await this.storage.removeItem('LastAuthUser');
        cleared = true;
      });
    } catch {
      return cleared;
    }
    if (!cleared) return false;
    this.pendingSession = null;
    this.pendingUsername = null;
    this.pendingSignInDetails = null;
    this.crossTabSync?.broadcast(this.signOutEvent(rejected.accessToken, at, false));
    return true;
  }

  private async startTotpSetup(): Promise<SignInOutput> {
    const response = await this.call<Record<string, unknown>>(this.flowEndpoint, {
      operation: 'AssociateSoftwareToken',
      body: { Session: this.pendingSession },
    });
    this.pendingSession = (response['Session'] as string) ?? this.pendingSession;
    this.pendingChallenge = 'TOTP_SETUP';
    this.persistPendingState();
    return {
      isSignedIn: false,
      nextStep: {
        signInStep: 'CONTINUE_SIGN_IN_WITH_TOTP_SETUP',
        totpSetupDetails: totpSetupDetails(response['SecretCode'] as string, this.pendingUsername ?? undefined),
      },
    };
  }

  private startEmailSetup(): SignInOutput {
    this.pendingChallenge = 'EMAIL_SETUP';
    this.persistPendingState();
    return { isSignedIn: false, nextStep: { signInStep: 'CONTINUE_SIGN_IN_WITH_EMAIL_SETUP' } };
  }

  private async handleChallenge(response: Record<string, unknown>, clientMetadata: ClientMetadata | undefined): Promise<SignInOutput> {
    const challengeName = response['ChallengeName'] as string;
    const params = (response['ChallengeParameters'] ?? {}) as Record<string, string>;
    this.pendingSession = (response['Session'] as string) ?? null;
    this.pendingUsername = params['USERNAME'] ?? params['USER_ID_FOR_SRP'] ?? this.pendingUsername;
    this.pendingChallenge = challengeName;
    this.persistPendingState();

    switch (challengeName) {
      case 'SELECT_CHALLENGE': {
        const available = (response['AvailableChallenges'] ?? []) as string[];
        return {
          isSignedIn: false,
          nextStep: {
            signInStep: 'CONTINUE_SIGN_IN_WITH_FIRST_FACTOR_SELECTION',
            availableFactors: available as AuthFactorType[],
          },
        };
      }
      case 'CUSTOM_CHALLENGE': {
        return {
          isSignedIn: false,
          nextStep: {
            signInStep: 'CONFIRM_SIGN_IN_WITH_CUSTOM_CHALLENGE',
            additionalInfo: params,
          },
        };
      }
      case 'WEB_AUTHN': {
        const optionsJson = params['CREDENTIAL_REQUEST_OPTIONS'];
        if (!optionsJson) throw new PasskeyError('InvalidPasskeyAuthenticationOptions', 'Missing CREDENTIAL_REQUEST_OPTIONS in WEB_AUTHN challenge');

        const { getPasskey } = await import('./passkey/index');
        let credential: Awaited<ReturnType<typeof getPasskey>>;
        try {
          credential = await getPasskey(JSON.parse(optionsJson));
        } catch (err) {
          this.clearPendingChallenge();
          throw err;
        }
        // chained WEB_AUTHN recurses through handleChallenge and re-runs the passkey ceremony
        const response = await this.call<Record<string, unknown>>(this.flowEndpoint, {
          operation: 'RespondToAuthChallenge',
          body: {
            ChallengeName: 'WEB_AUTHN',
            ClientId: this.config.clientId,
            Session: this.pendingSession,
            ChallengeResponses: {
              USERNAME: this.requirePendingUsername(),
              CREDENTIAL: JSON.stringify(credential),
            },
          },
        });

        if (response['AuthenticationResult']) {
          const result = response['AuthenticationResult'] as Record<string, unknown>;
          await this.storeTokens(result);
          this.clearPendingChallenge();
          return { isSignedIn: true, nextStep: { signInStep: 'DONE' } };
        }

        return this.handleChallenge(response, clientMetadata);
      }
      case 'DEVICE_SRP_AUTH': {
        const deviceResponse = await this.respondToDeviceSrp(clientMetadata);
        if (deviceResponse['AuthenticationResult']) {
          await this.storeTokens(deviceResponse['AuthenticationResult'] as Record<string, unknown>);
          this.clearPendingChallenge();
          return { isSignedIn: true, nextStep: { signInStep: 'DONE' } };
        }
        return this.handleChallenge(deviceResponse, clientMetadata);
      }
      case 'NEW_PASSWORD_REQUIRED': {
        const requiredAttrs = params['requiredAttributes']
          ? this.parseChallengeJson<string[]>(params['requiredAttributes']).map((attr) => attr.replace(/^userAttributes\./, ''))
          : undefined;
        return {
          isSignedIn: false,
          nextStep: { signInStep: 'CONFIRM_SIGN_IN_WITH_NEW_PASSWORD_REQUIRED', missingAttributes: requiredAttrs },
        };
      }
      case 'SMS_MFA': {
        return {
          isSignedIn: false,
          nextStep: {
            signInStep: 'CONFIRM_SIGN_IN_WITH_SMS_CODE',
            codeDeliveryDetails: parseCodeDelivery(params['CODE_DELIVERY_DELIVERY_MEDIUM']
              ? { Destination: params['CODE_DELIVERY_DESTINATION'], DeliveryMedium: params['CODE_DELIVERY_DELIVERY_MEDIUM'], AttributeName: params['CODE_DELIVERY_ATTRIBUTE_NAME'] }
              : undefined),
          },
        };
      }
      case 'EMAIL_OTP': {
        return {
          isSignedIn: false,
          nextStep: {
            signInStep: 'CONFIRM_SIGN_IN_WITH_EMAIL_CODE',
            codeDeliveryDetails: parseCodeDelivery(params['CODE_DELIVERY_DELIVERY_MEDIUM']
              ? { Destination: params['CODE_DELIVERY_DESTINATION'], DeliveryMedium: params['CODE_DELIVERY_DELIVERY_MEDIUM'], AttributeName: params['CODE_DELIVERY_ATTRIBUTE_NAME'] }
              : undefined),
          },
        };
      }
      case 'SOFTWARE_TOKEN_MFA': {
        return {
          isSignedIn: false,
          nextStep: { signInStep: 'CONFIRM_SIGN_IN_WITH_TOTP_CODE' },
        };
      }
      case 'SMS_OTP': {
        return {
          isSignedIn: false,
          nextStep: {
            signInStep: 'CONFIRM_SIGN_IN_WITH_SMS_CODE',
            codeDeliveryDetails: parseCodeDelivery(params['CODE_DELIVERY_DELIVERY_MEDIUM']
              ? { Destination: params['CODE_DELIVERY_DESTINATION'], DeliveryMedium: params['CODE_DELIVERY_DELIVERY_MEDIUM'], AttributeName: params['CODE_DELIVERY_ATTRIBUTE_NAME'] }
              : undefined),
          },
        };
      }
      case 'SELECT_MFA_TYPE': {
        const canChoose = params['MFAS_CAN_CHOOSE'] ? this.parseChallengeJson<string[]>(params['MFAS_CAN_CHOOSE']) : [];
        const mapType = (s: string): MFAType => {
          if (s === 'SMS_MFA') return 'SMS';
          if (s === 'SOFTWARE_TOKEN_MFA') return 'TOTP';
          if (s === 'EMAIL_OTP') return 'EMAIL';
          return s as MFAType;
        };
        return {
          isSignedIn: false,
          nextStep: {
            signInStep: 'CONTINUE_SIGN_IN_WITH_MFA_SELECTION',
            allowedMFATypes: canChoose.map(mapType),
          },
        };
      }
      case 'MFA_SETUP': {
        const canSetup = params['MFAS_CAN_SETUP'] ? this.parseChallengeJson<string[]>(params['MFAS_CAN_SETUP']) : [];
        const mapType = (s: string): MFAType => {
          if (s === 'SMS_MFA') return 'SMS';
          if (s === 'SOFTWARE_TOKEN_MFA') return 'TOTP';
          if (s === 'EMAIL_OTP') return 'EMAIL';
          return s as MFAType;
        };
        const offered = canSetup.map(mapType);
        const allowed = offered.filter((type) => type === 'TOTP' || type === 'EMAIL');
        if (allowed.includes('TOTP') && allowed.includes('EMAIL')) {
          return {
            isSignedIn: false,
            nextStep: {
              signInStep: 'CONTINUE_SIGN_IN_WITH_MFA_SETUP_SELECTION',
              allowedMFATypes: allowed,
            },
          };
        }
        if (allowed.includes('EMAIL')) return this.startEmailSetup();
        if (allowed.includes('TOTP')) return this.startTotpSetup();
        this.clearPendingChallenge();
        throw sdkError(`Cannot initiate MFA setup from available types: ${offered.join(', ')}`, 'SignInException', 'Allow TOTP or email MFA in the user pool, so users can set up MFA during sign-in.');
      }
      default:
        this.clearPendingChallenge();
        throw new CognitoAuthError(`Unsupported challenge: ${challengeName}`, 'SignInException');
    }
  }

  private get signInStateKey(): string {
    return `CognitoSignInState.${this.config.clientId}`;
  }

  private parseChallengeJson<T>(raw: string): T {
    try {
      return JSON.parse(raw) as T;
    } catch (err) {
      this.clearPendingChallenge();
      throw err;
    }
  }

  private persistPendingState(): void {
    if (!this.pendingChallenge) return;
    try {
      this.pendingStore.set(this.signInStateKey, JSON.stringify({
        kind: 'pending',
        username: this.pendingUsername,
        signInDetails: this.pendingSignInDetails,
        challengeName: this.pendingChallenge,
        session: this.pendingSession,
        region: this.signInEndpoint ? this.regionOf(this.signInEndpoint) : null,
        expiresAt: Date.now() + SIGN_IN_STATE_TTL_MS,
      }));
    } catch {
      signInStateKeys.delete(this.signInStateKey);
    }
  }

  private async loadPendingState(): Promise<void> {
    if (this.pendingChallenge) return;
    const raw = await this.pendingStore.get(this.signInStateKey);
    if (!raw) return;
    try {
      const saved = JSON.parse(raw) as {
        kind?: unknown;
        username: string | null;
        signInDetails?: CognitoAuthSignInDetails | null;
        challengeName: string | null;
        session: string | null;
        region?: unknown;
        expiresAt: number;
      };
      if (saved.kind !== 'pending') return;
      if (typeof saved.expiresAt !== 'number' || Date.now() >= saved.expiresAt) {
        this.pendingStore.remove(this.signInStateKey);
        return;
      }
      this.pendingUsername = saved.username ?? null;
      this.pendingSignInDetails = saved.signInDetails && typeof saved.signInDetails === 'object' ? saved.signInDetails : null;
      this.pendingChallenge = saved.challengeName ?? null;
      this.pendingSession = saved.session ?? null;
      this.signInEndpoint = isRegion(saved.region) ? this.endpointFor(saved.region) : null;
    } catch {
      this.pendingStore.remove(this.signInStateKey);
    }
  }

  private clearPendingChallenge(): void {
    this.pendingSession = null;
    this.pendingUsername = null;
    this.pendingSignInDetails = null;
    this.pendingChallenge = null;
    this.signInEndpoint = null;
    this.pendingStore.remove(this.signInStateKey);
  }

  private requirePendingUsername(): string {
    if (this.pendingUsername === null) {
      throw sdkError('No sign-in in progress', 'SignInException', PENDING_SIGN_IN_SUGGESTION);
    }
    return this.pendingUsername;
  }

  private async signInWithSRP(
    input: SignInInput,
    initiate?: { authFlow?: string; extraParams?: Record<string, string> },
  ): Promise<SignInOutput> {
    if (!input.password) throw sdkError('Password is required for SRP auth', 'EmptySignInPassword', PASSWORD_SUGGESTION);

    const poolName = this.config.userPoolId.split('_')[1];
    const helper = new AuthenticationHelper(poolName);
    const largeA = await helper.getLargeAValue();

    const initResponse = await this.call<Record<string, unknown>>(this.flowEndpoint, {
      operation: 'InitiateAuth',
      body: {
        AuthFlow: initiate?.authFlow ?? 'USER_SRP_AUTH',
        ClientId: this.config.clientId,
        AuthParameters: {
          USERNAME: input.username,
          SRP_A: largeA.toString(16),
          ...(initiate?.extraParams ?? {}),
        },
        ClientMetadata: input.options?.clientMetadata,
      },
    });

    if (initResponse['ChallengeName'] !== 'PASSWORD_VERIFIER') {
      return this.handleChallenge(initResponse, input.options?.clientMetadata);
    }

    const respondResponse = await this.respondToPasswordVerifier(
      helper,
      initResponse['ChallengeParameters'] as Record<string, string>,
      input.password,
      input.options?.clientMetadata,
      initResponse['Session'] as string | undefined,
    );

    if (respondResponse['AuthenticationResult']) {
      const result = respondResponse['AuthenticationResult'] as Record<string, unknown>;
      await this.storeTokens(result);
      this.clearPendingChallenge();
      return { isSignedIn: true, nextStep: { signInStep: 'DONE' } };
    }

    return this.handleChallenge(respondResponse, input.options?.clientMetadata);
  }

  private async signInWithCustomSRP(input: SignInInput): Promise<SignInOutput> {
    if (!input.password) throw sdkError('Password is required for custom SRP auth', 'EmptySignInPassword', PASSWORD_SUGGESTION);

    const poolName = this.config.userPoolId.split('_')[1];
    const helper = new AuthenticationHelper(poolName);
    const largeA = await helper.getLargeAValue();

    const initResponse = await this.call<Record<string, unknown>>(this.flowEndpoint, {
      operation: 'InitiateAuth',
      body: {
        AuthFlow: 'CUSTOM_AUTH',
        ClientId: this.config.clientId,
        AuthParameters: {
          USERNAME: input.username,
          SRP_A: largeA.toString(16),
          CHALLENGE_NAME: 'SRP_A',
        },
        ClientMetadata: input.options?.clientMetadata,
      },
    });

    if (initResponse['ChallengeName'] !== 'PASSWORD_VERIFIER') {
      return this.handleChallenge(initResponse, input.options?.clientMetadata);
    }

    const respondResponse = await this.respondToPasswordVerifier(
      helper,
      initResponse['ChallengeParameters'] as Record<string, string>,
      input.password,
      input.options?.clientMetadata,
      initResponse['Session'] as string | undefined,
    );

    if (respondResponse['AuthenticationResult']) {
      const result = respondResponse['AuthenticationResult'] as Record<string, unknown>;
      await this.storeTokens(result);
      this.clearPendingChallenge();
      return { isSignedIn: true, nextStep: { signInStep: 'DONE' } };
    }

    return this.handleChallenge(respondResponse, input.options?.clientMetadata);
  }

  private async respondToPasswordVerifier(
    helper: AuthenticationHelper,
    challengeParams: Record<string, string>,
    password: string,
    clientMetadata?: Record<string, string>,
    session?: string,
  ): Promise<Record<string, unknown>> {
    const poolName = this.config.userPoolId.split('_')[1];
    const srpB = challengeParams['SRP_B'];
    const salt = challengeParams['SALT'];
    const secretBlock = challengeParams['SECRET_BLOCK'];
    const serverUsername = challengeParams['USER_ID_FOR_SRP'] ?? challengeParams['USERNAME'];
    this.pendingUsername = serverUsername;

    const { default: BigInteger } = await import('./srp/BigInteger');
    const hkdf = await helper.getPasswordAuthenticationKey(
      serverUsername,
      password,
      new BigInteger(srpB, 16),
      new BigInteger(salt, 16),
    );

    const { timestamp, signature } = await passwordClaim(hkdf, poolName, serverUsername, secretBlock);

    return this.call<Record<string, unknown>>(this.flowEndpoint, {
      operation: 'RespondToAuthChallenge',
      body: {
        ChallengeName: 'PASSWORD_VERIFIER',
        ClientId: this.config.clientId,
        ChallengeResponses: {
          USERNAME: serverUsername,
          PASSWORD_CLAIM_SECRET_BLOCK: secretBlock,
          TIMESTAMP: timestamp,
          PASSWORD_CLAIM_SIGNATURE: signature,
        },
        Session: session,
        ClientMetadata: clientMetadata,
      },
    });
  }

  private async respondToDeviceSrp(clientMetadata: ClientMetadata | undefined): Promise<Record<string, unknown>> {
    const username = this.requirePendingUsername();
    const device = await this.loadDevice(username);
    if (!device) {
      this.clearPendingChallenge();
      throw new CognitoAuthError('Cognito asked for device authentication, but no remembered device is stored for this user', 'SignInException');
    }
    const helper = new AuthenticationHelper(device.deviceGroupKey);
    const largeA = await helper.getLargeAValue();
    const srpResponse = await this.call<Record<string, unknown>>(this.flowEndpoint, {
      operation: 'RespondToAuthChallenge',
      body: {
        ChallengeName: 'DEVICE_SRP_AUTH',
        ClientId: this.config.clientId,
        Session: this.pendingSession,
        ChallengeResponses: { USERNAME: username, SRP_A: largeA.toString(16), DEVICE_KEY: device.deviceKey },
        ClientMetadata: clientMetadata,
      },
    });
    const params = srpResponse['ChallengeParameters'] as Record<string, string> | undefined;
    if (srpResponse['ChallengeName'] !== 'DEVICE_PASSWORD_VERIFIER' || !params?.['SRP_B'] || !params['SALT'] || !params['SECRET_BLOCK']) {
      this.clearPendingChallenge();
      throw new CognitoAuthError(`Expected a DEVICE_PASSWORD_VERIFIER challenge with SRP_B, SALT and SECRET_BLOCK, but Cognito returned ${String(srpResponse['ChallengeName'])}`, 'SignInException');
    }
    const { default: BigInteger } = await import('./srp/BigInteger');
    const hkdf = await helper.getPasswordAuthenticationKey(
      device.deviceKey,
      device.randomPassword,
      new BigInteger(params['SRP_B'], 16),
      new BigInteger(params['SALT'], 16),
    );
    const { timestamp, signature } = await passwordClaim(hkdf, device.deviceGroupKey, device.deviceKey, params['SECRET_BLOCK']);
    return this.call<Record<string, unknown>>(this.flowEndpoint, {
      operation: 'RespondToAuthChallenge',
      body: {
        ChallengeName: 'DEVICE_PASSWORD_VERIFIER',
        ClientId: this.config.clientId,
        Session: srpResponse['Session'],
        ChallengeResponses: {
          USERNAME: params['USERNAME'] ?? username,
          PASSWORD_CLAIM_SECRET_BLOCK: params['SECRET_BLOCK'],
          TIMESTAMP: timestamp,
          PASSWORD_CLAIM_SIGNATURE: signature,
          DEVICE_KEY: device.deviceKey,
        },
        ClientMetadata: clientMetadata,
      },
    });
  }

  private async requireAccessToken(): Promise<string> {
    const { tokens } = await this.fetchAuthSession();
    assertAuthTokens(tokens);
    return tokens.accessToken.toString();
  }

  private endSession(): void {
    this.sessionGeneration += 1;
    this.refreshInFlight = null;
    this.lastRefresh = null;
  }

  private async runSignOut(work: () => Promise<void>): Promise<void> {
    this.endSession();
    this.signOutDepth += 1;
    try {
      await work();
    } finally {
      this.signOutDepth -= 1;
    }
  }

  private async isSessionCurrent(generation: number, refreshToken: string): Promise<boolean> {
    const stored = await this.storage.getItem('refreshToken');
    return stored === refreshToken && generation === this.sessionGeneration;
  }

  private refreshTokensSingleFlight(refreshToken: string, stamp: string | undefined, clientMetadata: ClientMetadata | undefined): Promise<RefreshedTokens> {
    if (this.refreshInFlight) return this.refreshInFlight;
    this.refreshStamp = stamp;
    this.refreshStartedAt = Date.now();
    const attempt: Promise<RefreshedTokens> = this.refreshTokens(refreshToken, this.sessionGeneration, stamp, this.refreshStartedAt, clientMetadata).finally(() => {
      if (this.refreshInFlight === attempt) this.refreshInFlight = null;
    });
    this.refreshInFlight = attempt;
    return attempt;
  }

  private async refreshTokens(
    refreshToken: string,
    generation: number,
    fromStamp: string | undefined,
    startedAt: number,
    clientMetadata: ClientMetadata | undefined,
  ): Promise<RefreshedTokens> {
    const clientSecret = await this.clientSecret?.();
    const deviceKey = await this.sessionDeviceKey();
    const previousIdToken = await this.storage.getItem('idToken');
    const response = await this.send<Record<string, unknown>>('refreshTokens', {
      operation: 'GetTokensFromRefreshToken',
      body: {
        ClientId: this.config.clientId,
        RefreshToken: refreshToken,
        ...(clientSecret ? { ClientSecret: clientSecret } : {}),
        ...(deviceKey ? { DeviceKey: deviceKey } : {}),
        ClientMetadata: clientMetadata,
      },
    });

    const result = response['AuthenticationResult'] as Record<string, unknown>;
    if (!result) throw new CognitoAuthError('Token refresh failed — no result', 'TokenRefreshException');
    if (!result['AccessToken']) throw new CognitoAuthError('Token refresh failed — no access token', 'TokenRefreshException');

    const written = new Map<string, string>();
    let expected = refreshToken;
    const set = async (key: string, value: string): Promise<void> => {
      if (!(await this.isSessionCurrent(generation, expected))) throw new RefreshDiscardedError();
      await this.storage.setItem(key, value);
      written.set(key, value);
      if (key === 'refreshToken') expected = value;
    };
    try {
      if (!(await this.isSessionCurrent(generation, refreshToken))) throw new RefreshDiscardedError();
      if (!result['RefreshToken']) await set('refreshToken', refreshToken);
      await this.writeTokens(result, set);
      if (!result['IdToken'] && previousIdToken !== null) {
        if (!(await this.isSessionCurrent(generation, expected))) throw new RefreshDiscardedError();
        if ((await this.storage.getItem('idToken')) === previousIdToken) await this.storage.removeItem('idToken');
      }
      if (!(await this.isSessionCurrent(generation, expected))) throw new RefreshDiscardedError();
    } catch (err) {
      if (err instanceof RefreshDiscardedError) await this.removeIfUnchanged(written);
      throw err;
    }
    this.lastRefresh = { fromStamp, startedAt, finishedAt: Date.now(), stamp: tokenStamp(result['AccessToken']), written };
    this.crossTabSync?.broadcast({ type: 'TOKEN_UPDATE', clientId: this.config.clientId, stamp: tokenStamp(result['AccessToken']) });

    this.emit({ event: 'tokenRefresh' });

    return {
      idToken: result['IdToken'] as string | undefined,
      accessToken: result['AccessToken'] as string,
      refreshToken: (result['RefreshToken'] as string) ?? refreshToken,
    };
  }

  private async storeTokens(result: Record<string, unknown>): Promise<void> {
    const signInDetails = this.pendingSignInDetails ?? undefined;
    const username = this.pendingUsername ?? tokenUsername(result['AccessToken']) ?? 'username';
    await this.confirmNewDevice(username, signInDetails?.loginId, result);
    if (this.tracksLastAuthUser) await this.storage.setItem('LastAuthUser', username);
    await this.writeTokens(result);
    if (signInDetails) {
      await this.storage.setItem('signInDetails', JSON.stringify(signInDetails));
    } else {
      await this.storage.removeItem('signInDetails');
    }
    this.crossTabSync?.broadcast({ type: 'SIGN_IN', clientId: this.config.clientId, stamp: tokenStamp(result['AccessToken']) });
    let payload: JwtPayload | undefined;
    try {
      payload = typeof result['IdToken'] === 'string' ? decodeJWT(result['IdToken']).payload : undefined;
    } catch {
      payload = undefined;
    }
    this.emit({ event: 'signedIn', data: toAuthUser(payload, signInDetails) });
  }

  private async confirmNewDevice(username: string, loginId: string | undefined, result: Record<string, unknown>): Promise<void> {
    const metadata = result['NewDeviceMetadata'] as { DeviceKey?: unknown; DeviceGroupKey?: unknown } | undefined;
    const deviceKey = metadata?.DeviceKey;
    const deviceGroupKey = metadata?.DeviceGroupKey;
    if (typeof deviceKey !== 'string' || typeof deviceGroupKey !== 'string' || typeof result['AccessToken'] !== 'string') return;
    try {
      const helper = new AuthenticationHelper(this.config.userPoolId.split('_')[1]);
      await helper.generateHashDevice(deviceGroupKey, deviceKey);
      await this.call(this.flowEndpoint, {
        operation: 'ConfirmDevice',
        body: {
          AccessToken: result['AccessToken'],
          DeviceKey: deviceKey,
          DeviceName: globalThis.navigator?.userAgent ?? USER_AGENT,
          DeviceSecretVerifierConfig: {
            Salt: bytesToBase64(hexToBytes(helper.getSaltDevices())),
            PasswordVerifier: bytesToBase64(hexToBytes(helper.getVerifierDevices())),
          },
        },
      });
      const names = loginId && loginId !== username ? [username, loginId] : [username];
      await this.saveDevice(names, tokenSub(result['AccessToken']), { deviceKey, deviceGroupKey, randomPassword: helper.getRandomPassword() });
    } catch {
      return;
    }
  }

  private async loadDevice(username: string): Promise<DeviceMetadata | undefined> {
    if (this.poolStorage) {
      const prefix = `${AUTH_KEY_PREFIX}.${this.config.clientId}.${username}`;
      try {
        const deviceKey = await this.poolStorage.getItem(`${prefix}.deviceKey`);
        const deviceGroupKey = await this.poolStorage.getItem(`${prefix}.deviceGroupKey`);
        const randomPassword = await this.poolStorage.getItem(`${prefix}.randomPasswordKey`);
        return deviceKey && deviceGroupKey && randomPassword ? { deviceKey, deviceGroupKey, randomPassword } : undefined;
      } catch {
        return undefined;
      }
    }
    try {
      const saved = JSON.parse((await this.storage.getItem('deviceMetadata')) ?? 'null') as (DeviceMetadata & { usernames?: unknown }) | null;
      if (!Array.isArray(saved?.usernames) || !saved.usernames.includes(username)) return undefined;
      const { deviceKey, deviceGroupKey, randomPassword } = saved;
      return typeof deviceKey === 'string' && typeof deviceGroupKey === 'string' && typeof randomPassword === 'string'
        ? { deviceKey, deviceGroupKey, randomPassword }
        : undefined;
    } catch {
      return undefined;
    }
  }

  private async sessionDeviceKey(): Promise<string | null> {
    if (!this.poolStorage) {
      try {
        const saved = JSON.parse((await this.storage.getItem('deviceMetadata')) ?? 'null') as { sub?: unknown; deviceKey?: unknown } | null;
        const sub = tokenSub(await this.storage.getItem('accessToken'));
        if (sub !== undefined && saved?.sub === sub && typeof saved.deviceKey === 'string') return saved.deviceKey;
      } catch {
        return null;
      }
    }
    try {
      return await this.storage.getItem('deviceKey');
    } catch {
      return null;
    }
  }

  private async forgetDevice(usernames: (string | undefined)[], deviceKey: string | undefined): Promise<void> {
    const names = [...new Set(usernames.filter((name): name is string => typeof name === 'string' && name !== ''))];
    try {
      if (this.poolStorage) {
        for (const name of names) {
          const prefix = `${AUTH_KEY_PREFIX}.${this.config.clientId}.${name}`;
          if (deviceKey !== undefined && (await this.poolStorage.getItem(`${prefix}.deviceKey`)) !== deviceKey) continue;
          for (const key of ['deviceKey', 'deviceGroupKey', 'randomPasswordKey']) await this.poolStorage.removeItem(`${prefix}.${key}`);
        }
        return;
      }
      const saved = JSON.parse((await this.storage.getItem('deviceMetadata')) ?? 'null') as { deviceKey?: unknown; usernames?: unknown } | null;
      const savedNames = Array.isArray(saved?.usernames) ? saved.usernames as unknown[] : [];
      const ours = deviceKey !== undefined ? saved?.deviceKey === deviceKey : names.some((name) => savedNames.includes(name));
      if (ours) await this.storage.removeItem('deviceMetadata');
    } catch {
      return;
    }
  }

  private async saveDevice(usernames: string[], sub: string | undefined, device: DeviceMetadata): Promise<void> {
    if (this.poolStorage) {
      for (const username of usernames) {
        const prefix = `${AUTH_KEY_PREFIX}.${this.config.clientId}.${username}`;
        await this.poolStorage.setItem(`${prefix}.deviceKey`, device.deviceKey);
        await this.poolStorage.setItem(`${prefix}.deviceGroupKey`, device.deviceGroupKey);
        await this.poolStorage.setItem(`${prefix}.randomPasswordKey`, device.randomPassword);
      }
      return;
    }
    await this.storage.setItem('deviceMetadata', JSON.stringify({ usernames, sub, ...device }));
  }

  private async writeTokens(
    result: Record<string, unknown>,
    set: (key: string, value: string) => Promise<void> = (key, value) => this.storage.setItem(key, value),
  ): Promise<void> {
    if (result['RefreshToken']) await set('refreshToken', result['RefreshToken'] as string);
    if (result['IdToken']) await set('idToken', result['IdToken'] as string);
    if (result['AccessToken']) await set('accessToken', result['AccessToken'] as string);

    let iat: unknown;
    try {
      iat = decodeJWT(result['AccessToken'] as string).payload.iat;
    } catch {
      iat = undefined;
    }
    await set('clockDrift', String(typeof iat === 'number' && iat > 0 ? iat * 1000 - Date.now() : 0));
    await set('clockDriftUnit', CLOCK_DRIFT_UNIT);
  }

  private async removeIfUnchanged(written: Map<string, string>): Promise<void> {
    for (const [key, value] of written) {
      if ((await this.storage.getItem(key)) === value) await this.storage.removeItem(key);
    }
  }

  private async clearStoredTokens(): Promise<void> {
    await this.storage.removeItem('idToken');
    await this.storage.removeItem('accessToken');
    await this.storage.removeItem('refreshToken');
    await this.storage.removeItem('clockDrift');
    await this.storage.removeItem('clockDriftUnit');
    await this.storage.removeItem('signInDetails');
    if (this.tracksLastAuthUser) await this.storage.removeItem('LastAuthUser');
  }
}

interface DeviceMetadata {
  deviceKey: string;
  deviceGroupKey: string;
  randomPassword: string;
}

function isMissingDevice(err: unknown): boolean {
  return err instanceof CognitoAuthError && err.name === 'ResourceNotFoundException' && err.message.includes('Device does not exist');
}

const DEVICE_KEY_CHALLENGES = new Set(['PASSWORD_VERIFIER', 'CUSTOM_CHALLENGE', 'SMS_MFA', 'SOFTWARE_TOKEN_MFA', 'EMAIL_OTP', 'SMS_OTP']);

async function passwordClaim(hkdf: Uint8Array, poolName: string, username: string, secretBlock: string): Promise<{ timestamp: string; signature: string }> {
  const dateNow = new Date();
  const months = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
  const days = ['Sun','Mon','Tue','Wed','Thu','Fri','Sat'];
  const timestamp = `${days[dateNow.getUTCDay()]} ${months[dateNow.getUTCMonth()]} ${dateNow.getUTCDate()} ${String(dateNow.getUTCHours()).padStart(2,'0')}:${String(dateNow.getUTCMinutes()).padStart(2,'0')}:${String(dateNow.getUTCSeconds()).padStart(2,'0')} UTC ${dateNow.getUTCFullYear()}`;

  const mac = new Sha256(hkdf);
  mac.update(utf8Encode(poolName));
  mac.update(utf8Encode(username));
  mac.update(base64ToBytes(secretBlock));
  mac.update(utf8Encode(timestamp));
  const signature = bytesToBase64(await mac.digest());
  return { timestamp, signature };
}

interface RefreshedTokens {
  idToken?: string;
  accessToken: string;
  refreshToken: string;
}

const EXPIRY_TOLERANCE_MS = 5000;

const USER_CONTEXT_DATA_OPERATIONS = new Set(['InitiateAuth', 'RespondToAuthChallenge', 'SignUp', 'ConfirmSignUp', 'ResendConfirmationCode']);

const CLOCK_DRIFT_UNIT = 'ms';

const AUTHENTICATION_ERROR_NAMES = [
  'NotAuthorizedException',
  'TokenRevokedException',
  'UserNotFoundException',
  'PasswordResetRequiredException',
  'UserNotConfirmedException',
  'RefreshTokenReuseException',
];

function isAuthenticationError(err: unknown): boolean {
  const name = (err as { name?: unknown } | null)?.name;
  if (typeof name !== 'string' || !AUTHENTICATION_ERROR_NAMES.some((errorName) => name.startsWith(errorName))) return false;
  return !/unable to verify secret hash/i.test(String((err as { message?: unknown }).message ?? ''));
}

function endpointResolver(
  primaryRegion: string,
  endpoint: CognitoAuthConfig['endpoint'],
  withMrr: boolean,
): (region: string) => string {
  if (typeof endpoint === 'function') {
    return (region) => {
      const url: unknown = endpoint(region);
      if (typeof url !== 'string' || url === '') {
        throw sdkError(`endpoint function must return a non-empty URL string for region ${region}`, 'ConfigurationException', 'Return a URL for every region, for example (region) => `https://cognito-idp.${region}.amazonaws.com`.');
      }
      assertSecureEndpoint(url);
      return url;
    };
  }
  if (endpoint === undefined) return (region) => resolveEndpoint(region);
  if (typeof endpoint !== 'string' || endpoint === '') {
    throw sdkError('endpoint must be a URL string or a function (region) => url', 'ConfigurationException', "Pass a URL such as 'https://cognito-idp.us-east-1.amazonaws.com', or leave endpoint out to use Cognito's default.");
  }
  assertSecureEndpoint(endpoint);
  const defaultEndpoint = resolveEndpoint(primaryRegion);
  if (endpoint === defaultEndpoint || endpoint === `${defaultEndpoint}/`) return (region) => resolveEndpoint(region);
  if (withMrr) {
    throw sdkError('mrrConfig needs endpoint to be a function (region) => url, so every region has an endpoint', 'ConfigurationException', 'Pass endpoint as a function, for example (region) => `https://proxy.example.com/${region}`.');
  }
  return (region) => (region === primaryRegion ? endpoint : resolveEndpoint(region));
}

function assertSecureEndpoint(endpoint: string): void {
  let url: URL;
  try {
    url = new URL(endpoint);
  } catch {
    throw sdkError(`endpoint must be a valid URL: ${endpoint}`, 'ConfigurationException', 'Pass an absolute URL that starts with https://.');
  }
  const loopback = url.hostname === 'localhost' || url.hostname === '127.0.0.1' || url.hostname === '[::1]';
  if (url.protocol === 'https:' || (url.protocol === 'http:' && loopback)) return;
  throw sdkError(`endpoint must use https://, or http:// on localhost, 127.0.0.1 or [::1]: ${endpoint}`, 'ConfigurationException', 'Use an https:// URL. Plain http:// works only on localhost, 127.0.0.1 and [::1], for local testing.');
}

function getRegionFromUserPoolId(userPoolId: string): string {
  const region = userPoolId.split('_')[0];
  if (!userPoolId.includes('_') || !region) throw new InvalidUserPoolIdException();
  return region;
}

function toAuthUser(payload: JwtPayload | undefined, signInDetails: CognitoAuthSignInDetails | undefined): AuthUser {
  const user: AuthUser = {
    username: payload?.['cognito:username'] as string,
    userId: payload?.sub as string,
  };
  if (signInDetails) user.signInDetails = signInDetails;
  return user;
}

class RefreshDiscardedError extends Error {}

interface CompletedRefresh {
  fromStamp: string | undefined;
  startedAt: number;
  finishedAt: number;
  stamp: string | undefined;
  written: Map<string, string>;
}

interface SignOutClaim {
  extraStamps: string[];
  revived: CompletedRefresh | null;
}

interface RefreshSnapshot {
  inFlight: Promise<RefreshedTokens> | null;
  fromStamp: string | undefined;
  startedAt: number;
  last: CompletedRefresh | null;
}

const SIGN_IN_STATE_TTL_MS = 3 * 60 * 1000;
const AUTO_SIGN_IN_TTL_MS = 3 * 60 * 1000;
const SIGN_UP_SESSION_TTL_MS = 15 * 60 * 1000;

const AUTO_SIGN_IN_STATE_KEY = 'autoSignInState';

const REGION_PATTERN = /^[a-z]{2}(-[a-z]+)+-\d+$/;

function isRegion(value: unknown): value is string {
  return typeof value === 'string' && REGION_PATTERN.test(value);
}

function resumesWithSession(options: SignInInput['options']): boolean {
  return options?.authFlowType === 'USER_AUTH' && options.preferredChallenge !== 'PASSWORD' && options.preferredChallenge !== 'PASSWORD_SRP';
}
const CROSS_TAB_WAIT_MS = 1000;

interface SyncKeyValueStore {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

function createInMemoryStore(): SyncKeyValueStore {
  const map = new Map<string, string>();
  return {
    getItem: (key) => (map.has(key) ? (map.get(key) as string) : null),
    setItem: (key, value) => { map.set(key, value); },
    removeItem: (key) => { map.delete(key); },
  };
}

function createSignInStateStorage(): SyncKeyValueStore {
  try {
    if (typeof window !== 'undefined' && window.sessionStorage) {
      window.sessionStorage.setItem('__cognitoSignInStateProbe__', '1');
      window.sessionStorage.removeItem('__cognitoSignInStateProbe__');
      return window.sessionStorage;
    }
  } catch {
    return createInMemoryStore();
  }
  return createInMemoryStore();
}

const signInStateStorage: SyncKeyValueStore = createSignInStateStorage();
const signInStateIsTabScoped = typeof window !== 'undefined' && signInStateStorage === window.sessionStorage;
const signInStateKeys = new Set<string>();

interface PendingStateStore {
  get(key: string): Promise<string | null>;
  set(key: string, value: string): void;
  remove(key: string): void;
  flush(): Promise<void>;
}

const processPendingStore: PendingStateStore = {
  get: async (key) => signInStateStorage.getItem(key),
  set: (key, value) => {
    signInStateStorage.setItem(key, value);
    signInStateKeys.add(key);
  },
  remove: (key) => { signInStateStorage.removeItem(key); },
  flush: async () => undefined,
};

function requestPendingStore(storage: StorageAdapter, storageKey: string): PendingStateStore {
  let last: Promise<void> = Promise.resolve();
  let failure: unknown;
  let failed = false;
  const track = (write: Promise<void>): void => {
    const settled = write.catch((err: unknown) => {
      if (!failed) {
        failed = true;
        failure = err;
      }
    });
    last = last.then(() => settled);
  };
  return {
    get: async () => {
      await last;
      return storage.getItem(storageKey);
    },
    set: (_key, value) => track(storage.setItem(storageKey, value)),
    remove: () => track(storage.removeItem(storageKey)),
    flush: async () => {
      await last;
      if (!failed) return;
      const err = failure;
      failed = false;
      failure = undefined;
      throw err;
    },
  };
}

// Cognito operations that take the client secret hash as a top level SecretHash body field
const SECRET_HASH_OPERATIONS = new Set(['SignUp', 'ConfirmSignUp', 'ResendConfirmationCode', 'ForgotPassword', 'ConfirmForgotPassword']);

export function resetSignInStateStore(): void {
  for (const key of signInStateKeys) {
    signInStateStorage.removeItem(key);
  }
  signInStateKeys.clear();
}

function tokenStamp(token: unknown): string | undefined {
  if (typeof token !== 'string' || !token) return undefined;
  try {
    const payload = decodeJWT(token).payload;
    if (typeof payload['jti'] === 'string') return payload['jti'];
    return `${String(payload['sub'])}:${String(payload['iat'])}:${String(payload['exp'])}`;
  } catch {
    return undefined;
  }
}

function spans(startedAt: number, finishedAt: number, at: number | undefined): boolean {
  return at !== undefined && startedAt <= at && at <= finishedAt;
}

function revivedRefresh(
  last: CompletedRefresh | null,
  stamp: string | undefined,
  event: TokenEvent,
  sameUser: boolean,
): CompletedRefresh | null {
  if (last === null || stamp === undefined || stamp !== last.stamp) return null;
  if (last.fromStamp === event.stamp) return last;
  return sameUser && spans(last.startedAt, last.finishedAt, event.at) ? last : null;
}

function isRevocable(token: string | null): boolean {
  if (!token) return false;
  try {
    return typeof decodeJWT(token).payload['origin_jti'] === 'string';
  } catch {
    return false;
  }
}

function tokenUsername(token: unknown): string | undefined {
  if (typeof token !== 'string' || !token) return undefined;
  try {
    const payload = decodeJWT(token).payload;
    const username = payload['username'] ?? payload['sub'];
    return typeof username === 'string' ? username : undefined;
  } catch {
    return undefined;
  }
}

function issuedAtOrBefore(token: unknown, time: number): boolean {
  if (typeof token !== 'string' || !token) return false;
  try {
    const iat = decodeJWT(token).payload['iat'];
    return typeof iat !== 'number' || iat * 1000 <= time;
  } catch {
    return false;
  }
}

function tokenSub(token: unknown): string | undefined {
  if (typeof token !== 'string' || !token) return undefined;
  try {
    const sub = decodeJWT(token).payload['sub'];
    return typeof sub === 'string' ? sub : undefined;
  } catch {
    return undefined;
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, ms);
    (timer as { unref?: () => void }).unref?.();
  });
}

/** Same as `new CognitoAuth(config)`. */
export function createCognitoAuth(config: CognitoAuthConfig): CognitoAuth {
  return new CognitoAuth(config);
}
