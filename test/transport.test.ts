import { jest } from '@jest/globals';
import { resolveEndpoint, cognitoFetch, REQUEST_TIMEOUT_MS } from '../src/transport';
import { NotAuthorizedException } from '../src/types';
import { readFileSync } from 'fs';
import { USER_AGENT, SDK_VERSION } from '../src/version';

test('SDK_VERSION matches the package.json version', () => {
  expect(SDK_VERSION).toBe((JSON.parse(readFileSync('package.json', 'utf8')) as { version: string }).version);
});

describe('resolveEndpoint', () => {
  test('builds the regional endpoint from the region', () => {
    expect(resolveEndpoint('us-west-2')).toBe('https://cognito-idp.us-west-2.amazonaws.com');
  });

  test('uses an explicit endpoint override when provided', () => {
    expect(resolveEndpoint('us-east-1', 'https://proxy.example.com')).toBe('https://proxy.example.com');
  });
});

function fakeResponse(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: new Headers(headers),
    json: async () => body,
  } as Response;
}

describe('cognitoFetch', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  test('returns the parsed body and sets the target and content-type headers', async () => {
    const fetchMock = jest.fn<(url: string, init: RequestInit) => Promise<Response>>(async () => fakeResponse(200, { ok: true }));
    (global as unknown as { fetch: unknown }).fetch = fetchMock;

    const res = await cognitoFetch<{ ok: boolean }>('https://e', { operation: 'InitiateAuth', body: { a: 1 } });

    expect(res).toEqual({ ok: true });
    const init = fetchMock.mock.calls[0][1] as RequestInit;
    const headers = init.headers as Record<string, string>;
    expect(headers['X-Amz-Target']).toBe('AWSCognitoIdentityProviderService.InitiateAuth');
    expect(headers['Content-Type']).toBe('application/x-amz-json-1.1');
    expect(headers['X-Amz-User-Agent']).toBe(USER_AGENT);
  });

  test('sends the request through the target fetch instead of the global fetch', async () => {
    const globalFetch = jest.fn<(url: string, init: RequestInit) => Promise<Response>>(async () => fakeResponse(200, {}));
    (global as unknown as { fetch: unknown }).fetch = globalFetch;
    const customFetch = jest.fn<(url: string, init: RequestInit) => Promise<Response>>(async () => fakeResponse(200, { ok: true }));

    const res = await cognitoFetch<{ ok: boolean }>({ url: 'https://api.example.com/cognito', fetch: customFetch }, { operation: 'GetUser', body: {} });

    expect(res).toEqual({ ok: true });
    expect(globalFetch).not.toHaveBeenCalled();
    expect(customFetch.mock.calls[0][0]).toBe('https://api.example.com/cognito');
    expect((customFetch.mock.calls[0][1].headers as Record<string, string>)['X-Amz-Target']).toBe('AWSCognitoIdentityProviderService.GetUser');
  });

  test('calls the target fetch unbound, so the browser fetch can be passed as is', async () => {
    const thisValues: unknown[] = [];
    const browserLikeFetch = function (this: unknown) {
      thisValues.push(this);
      if (this !== undefined && this !== globalThis) throw new TypeError("Failed to execute 'fetch' on 'Window': Illegal invocation");
      return Promise.resolve(fakeResponse(200, { ok: true }));
    };

    const res = await cognitoFetch<{ ok: boolean }>({ url: 'https://api.example.com/cognito', fetch: browserLikeFetch }, { operation: 'GetUser', body: {} });

    expect(res).toEqual({ ok: true });
    expect(thisValues).toEqual([undefined]);
  });

  test('treats an empty success body as {} and does not retry', async () => {
    const fetchMock = jest.fn<(url: string, init: RequestInit) => Promise<Response>>(async () => ({
      ok: true,
      status: 200,
      headers: new Headers(),
      json: async () => { throw new SyntaxError('Unexpected end of JSON input'); },
    } as unknown as Response));
    (global as unknown as { fetch: unknown }).fetch = fetchMock;

    const res = await cognitoFetch('https://e', { operation: 'DeleteUserAttributes', body: {} });

    expect(res).toEqual({});
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  test('throws a typed error on a client error and does not retry', async () => {
    const fetchMock = jest.fn<(url: string, init: RequestInit) => Promise<Response>>(async () => fakeResponse(400, { __type: 'NotAuthorizedException', message: 'bad' }));
    (global as unknown as { fetch: unknown }).fetch = fetchMock;

    await expect(cognitoFetch('https://e', { operation: 'X', body: {} }))
      .rejects.toBeInstanceOf(NotAuthorizedException);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  test('parses the error type from the x-amzn-errortype header', async () => {
    const fetchMock = jest.fn<(url: string, init: RequestInit) => Promise<Response>>(async () => fakeResponse(400, {}, { 'x-amzn-errortype': 'CodeMismatchException:abc' }));
    (global as unknown as { fetch: unknown }).fetch = fetchMock;

    await expect(cognitoFetch('https://e', { operation: 'X', body: {} }))
      .rejects.toMatchObject({ name: 'CodeMismatchException' });
  });

  test('retries on a 500 then succeeds', async () => {
    const fetchMock = jest.fn<(url: string, init: RequestInit) => Promise<Response>>()
      .mockResolvedValueOnce(fakeResponse(500, { message: 'server' }))
      .mockResolvedValueOnce(fakeResponse(200, { ok: true }));
    (global as unknown as { fetch: unknown }).fetch = fetchMock;

    const res = await cognitoFetch<{ ok: boolean }>('https://e', { operation: 'X', body: {} });
    expect(res).toEqual({ ok: true });
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  test('retries on a network error then succeeds', async () => {
    const fetchMock = jest.fn<(url: string, init: RequestInit) => Promise<Response>>()
      .mockRejectedValueOnce(new Error('network down'))
      .mockResolvedValueOnce(fakeResponse(200, { ok: true }));
    (global as unknown as { fetch: unknown }).fetch = fetchMock;

    const res = await cognitoFetch<{ ok: boolean }>('https://e', { operation: 'X', body: {} });
    expect(res).toEqual({ ok: true });
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  test('waits up to the timeout for a slow response without resending the request', async () => {
    jest.useFakeTimers();
    try {
      let respond: (response: Response) => void = () => undefined;
      const fetchMock = jest.fn<(url: string, init: RequestInit) => Promise<Response>>(
        () => new Promise<Response>((resolve) => { respond = resolve; }),
      );
      (global as unknown as { fetch: unknown }).fetch = fetchMock;

      const pending = cognitoFetch<{ UserSub: string }>('https://e', { operation: 'SignUp', body: {} });
      await jest.advanceTimersByTimeAsync(REQUEST_TIMEOUT_MS - 1000);
      respond(fakeResponse(200, { UserSub: 'sub-1' }));

      await expect(pending).resolves.toEqual({ UserSub: 'sub-1' });
      expect(fetchMock).toHaveBeenCalledTimes(1);
    } finally {
      jest.useRealTimers();
    }
  });

  test('retries after slow 5xx responses stop at the same 30 second deadline', async () => {
    jest.useFakeTimers();
    try {
      const fetchMock = jest.fn<(url: string, init: RequestInit) => Promise<Response>>(
        (_url, init) => new Promise<Response>((resolve, reject) => {
          const timer = setTimeout(() => { resolve(fakeResponse(503, { message: 'unavailable' })); }, 12_000);
          init.signal?.addEventListener('abort', () => {
            clearTimeout(timer);
            reject(new DOMException('The operation was aborted.', 'AbortError'));
          });
        }),
      );
      (global as unknown as { fetch: unknown }).fetch = fetchMock;
      const started = Date.now();

      const pending = cognitoFetch('https://e', { operation: 'InitiateAuth', body: {} });
      const settled = expect(pending).rejects.toMatchObject({ name: 'RequestTimeoutError' });
      await jest.advanceTimersByTimeAsync(REQUEST_TIMEOUT_MS + 60_000);

      await settled;
      expect(fetchMock).toHaveBeenCalledTimes(3);
      expect(Date.now() - started).toBeGreaterThanOrEqual(REQUEST_TIMEOUT_MS);
    } finally {
      jest.useRealTimers();
    }
  });

  test('a request with no response by the timeout fails once and is not resent', async () => {
    jest.useFakeTimers();
    try {
      const fetchMock = jest.fn<(url: string, init: RequestInit) => Promise<Response>>(
        (_url, init) => new Promise<Response>((_resolve, reject) => {
          init.signal?.addEventListener('abort', () => { reject(new DOMException('The operation was aborted.', 'AbortError')); });
        }),
      );
      (global as unknown as { fetch: unknown }).fetch = fetchMock;

      const pending = cognitoFetch('https://e', { operation: 'SignUp', body: {} });
      const settled = expect(pending).rejects.toMatchObject({ name: 'RequestTimeoutError', message: 'SignUp did not get a response from Cognito within 30 seconds' });
      await jest.advanceTimersByTimeAsync(REQUEST_TIMEOUT_MS + 60_000);

      await settled;
      expect(fetchMock).toHaveBeenCalledTimes(1);
    } finally {
      jest.useRealTimers();
    }
  });
});
