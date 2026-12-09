import { jest } from '@jest/globals';
import { globalSignOut, deleteUser } from '../src/methods/account';
import { UserUnAuthenticatedException } from '../src/types';

function fakeResponse(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return {
    ok: status === 200,
    status,
    headers: new Headers(headers),
    json: async () => body,
  } as Response;
}

describe('account methods', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  test('globalSignOut calls GlobalSignOut with the access token', async () => {
    const fetchMock = jest.fn<(url: string, init: RequestInit) => Promise<Response>>(async () => fakeResponse(200, {}));
    (global as unknown as { fetch: unknown }).fetch = fetchMock;

    await globalSignOut('https://e', 'at');

    const init = fetchMock.mock.calls[0][1] as RequestInit;
    const headers = init.headers as Record<string, string>;
    expect(headers['X-Amz-Target']).toBe('AWSCognitoIdentityProviderService.GlobalSignOut');
    expect(JSON.parse(init.body as string).AccessToken).toBe('at');
  });

  test('globalSignOut surfaces a service error to the caller', async () => {
    const fetchMock = jest.fn<(url: string, init: RequestInit) => Promise<Response>>(async () => fakeResponse(400, { __type: 'NotAuthorizedException', message: 'bad' }));
    (global as unknown as { fetch: unknown }).fetch = fetchMock;

    await expect(globalSignOut('https://e', 'at')).rejects.toMatchObject({ name: 'NotAuthorizedException' });
  });

  test('deleteUser calls DeleteUser with the access token', async () => {
    const fetchMock = jest.fn<(url: string, init: RequestInit) => Promise<Response>>(async () => fakeResponse(200, {}));
    (global as unknown as { fetch: unknown }).fetch = fetchMock;

    await deleteUser('https://e', 'at');

    const init = fetchMock.mock.calls[0][1] as RequestInit;
    const headers = init.headers as Record<string, string>;
    expect(headers['X-Amz-Target']).toBe('AWSCognitoIdentityProviderService.DeleteUser');
  });

  test.each([
    ['globalSignOut', globalSignOut],
    ['deleteUser', deleteUser],
  ])('%s throws UserUnAuthenticatedException with no access token', async (_name, call) => {
    await expect(call('https://e', '')).rejects.toBeInstanceOf(UserUnAuthenticatedException);
  });
});
