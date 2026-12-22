import {
  CognitoAuthError,
  NotAuthorizedException,
  UserNotFoundException,
  UsernameExistsException,
  CodeMismatchException,
  ExpiredCodeException,
  PasswordResetRequiredException,
  InvalidPasswordException,
  TooManyRequestsException,
} from './types';
import { USER_AGENT } from './version';
import { sdkError, NETWORK_SUGGESTION } from './sdkError';

const SERVICE = 'AWSCognitoIdentityProviderService';
const MAX_RETRIES = 3;
const BASE_DELAY_MS = 200;
export const REQUEST_TIMEOUT_MS = 30_000;

export type FetchFunction = (url: string, init: RequestInit) => Promise<Response>;
export type RequestTarget = string | { url: string; fetch: FetchFunction };

export interface CognitoRequest {
  operation: string;
  body: Record<string, unknown>;
}

export function resolveEndpoint(region: string, endpoint?: string): string {
  return endpoint ?? `https://cognito-idp.${region}.amazonaws.com`;
}

export function cognitoFetch<T>(target: RequestTarget, request: CognitoRequest): Promise<T> {
  return fetchWithRetries<T>(target, request, MAX_RETRIES);
}

export function cognitoFetchOnce<T>(target: RequestTarget, request: CognitoRequest): Promise<T> {
  return fetchWithRetries<T>(target, request, 0);
}

async function fetchWithRetries<T>(
  target: RequestTarget,
  request: CognitoRequest,
  maxRetries: number,
): Promise<T> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/x-amz-json-1.1',
    'X-Amz-Target': `${SERVICE}.${request.operation}`,
    'X-Amz-User-Agent': USER_AGENT,
  };
  const body = JSON.stringify(request.body);

  let lastError: Error | undefined;
  const deadline = Date.now() + REQUEST_TIMEOUT_MS;

  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    if (attempt > 0) {
      const delay = jitteredDelay(attempt);
      if (Date.now() + delay >= deadline) break;
      await sleep(delay);
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), deadline - Date.now());
    try {
      const init: RequestInit = { method: 'POST', headers, body, signal: controller.signal };
      // Called unbound: the browser's fetch throws "Illegal invocation" when called as a method of another object.
      const [url, send] = typeof target === 'string' ? [target, fetch] : [target.url, target.fetch];
      const response = await send(url, init);

      if (response.ok) {
        // A successful response may have an empty body (e.g. a 200 with no
        // content from a proxy). Fall back to {} instead of letting an empty-body
        // parse error be mistaken for a transient failure and retried.
        return (await response.json().catch(() => ({}))) as T;
      }

      const responseBody = (await response.json().catch(() => ({}))) as Record<string, unknown>;
      const errorType = parseErrorType(responseBody, response.headers);
      const errorMessage = (responseBody['message'] ?? responseBody['Message'] ?? 'Unknown error') as string;

      if (response.status >= 500 || errorType === 'TooManyRequestsException') {
        // only 500s count for automatic MRR failover
        const retryable = mapCognitoError(errorType, errorMessage);
        retryable.statusCode = response.status;
        lastError = retryable;
        continue;
      }

      const terminal = mapCognitoError(errorType, errorMessage);
      terminal.statusCode = response.status;
      throw terminal;
    } catch (err) {
      if (err instanceof CognitoAuthError) {
        throw err;
      }
      if (controller.signal.aborted) {
        const timeout = sdkError(`${request.operation} did not get a response from Cognito within ${REQUEST_TIMEOUT_MS / 1000} seconds`, 'RequestTimeoutError', NETWORK_SUGGESTION);
        timeout.underlyingError = err;
        throw timeout;
      }
      lastError = err instanceof Error ? err : new Error(String(err));
      continue;
    } finally {
      clearTimeout(timer);
    }
  }

  if (lastError instanceof CognitoAuthError) {
    throw lastError;
  }
  throw sdkError(lastError?.message ?? 'Request failed after retries', 'NetworkError', NETWORK_SUGGESTION);
}

/**
 * parses the Cognito error type from the response body or headers.
 */
function parseErrorType(body: Record<string, unknown>, headers: Headers): string {
  const typeHeader = headers.get('x-amzn-errortype');
  if (typeHeader) return typeHeader.split(':')[0];

  const typeField = (body['__type'] ?? '') as string;

  const hashIndex = typeField.lastIndexOf('#');
  return hashIndex >= 0 ? typeField.slice(hashIndex + 1) : typeField;
}

/**
 * maps a Cognito error type string to a typed error subclass.
 */
const ERROR_MAP: Record<string, (message: string) => CognitoAuthError> = {
  NotAuthorizedException: (m) => new NotAuthorizedException(m),
  UserNotFoundException: (m) => new UserNotFoundException(m),
  UsernameExistsException: (m) => new UsernameExistsException(m),
  CodeMismatchException: (m) => new CodeMismatchException(m),
  ExpiredCodeException: (m) => new ExpiredCodeException(m),
  PasswordResetRequiredException: (m) => new PasswordResetRequiredException(m),
  InvalidPasswordException: (m) => new InvalidPasswordException(m),
  TooManyRequestsException: (m) => new TooManyRequestsException(m),
};

function mapCognitoError(type: string, message: string): CognitoAuthError {
  const factory = ERROR_MAP[type];
  return factory ? factory(message) : new CognitoAuthError(message, type || 'UnknownError');
}

function jitteredDelay(attempt: number): number {
  const exp = BASE_DELAY_MS * 2 ** (attempt - 1);
  return Math.floor(exp * (0.5 + Math.random() * 0.5));
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
