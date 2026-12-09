import { jest } from '@jest/globals';
import { parseCodeDelivery, resetPassword, confirmResetPassword, updatePassword } from '../src/methods/password';
import { UserUnAuthenticatedException } from '../src/types';

function fakeResponse(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return {
    ok: status === 200,
    status,
    headers: new Headers(headers),
    json: async () => body,
  } as Response;
}

describe('parseCodeDelivery', () => {
  test('maps destination, medium, and attribute name', () => {
    expect(parseCodeDelivery({ Destination: 'a***@b.com', DeliveryMedium: 'EMAIL', AttributeName: 'email' }))
      .toEqual({ destination: 'a***@b.com', deliveryMedium: 'EMAIL', attributeName: 'email' });
  });

  test('returns empty object for null or non-object input', () => {
    expect(parseCodeDelivery(undefined)).toEqual({});
    expect(parseCodeDelivery('nope')).toEqual({});
  });
});

describe('password methods', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  test('resetPassword sends ForgotPassword and returns the confirm step with delivery', async () => {
    const fetchMock = jest.fn<(url: string, init: RequestInit) => Promise<Response>>(async () => fakeResponse(200, {
      CodeDeliveryDetails: { Destination: 'a***@b.com', DeliveryMedium: 'EMAIL', AttributeName: 'email' },
    }));
    (global as unknown as { fetch: unknown }).fetch = fetchMock;

    const out = await resetPassword('https://e', 'client1', { username: 'bob' }, undefined, undefined);

    const init = fetchMock.mock.calls[0][1] as RequestInit;
    const headers = init.headers as Record<string, string>;
    expect(headers['X-Amz-Target']).toBe('AWSCognitoIdentityProviderService.ForgotPassword');
    const body = JSON.parse(init.body as string);
    expect(body.ClientId).toBe('client1');
    expect(body.Username).toBe('bob');

    expect(out.isPasswordReset).toBe(false);
    expect(out.nextStep.resetPasswordStep).toBe('CONFIRM_RESET_PASSWORD_WITH_CODE');
    expect(out.nextStep.codeDeliveryDetails).toEqual({ destination: 'a***@b.com', deliveryMedium: 'EMAIL', attributeName: 'email' });
  });

  test('confirmResetPassword sends ConfirmForgotPassword with code and new password', async () => {
    const fetchMock = jest.fn<(url: string, init: RequestInit) => Promise<Response>>(async () => fakeResponse(200, {}));
    (global as unknown as { fetch: unknown }).fetch = fetchMock;

    await confirmResetPassword('https://e', 'client1', { username: 'bob', confirmationCode: '123456', newPassword: 'NewPass1!' }, undefined, undefined);

    const init = fetchMock.mock.calls[0][1] as RequestInit;
    const headers = init.headers as Record<string, string>;
    expect(headers['X-Amz-Target']).toBe('AWSCognitoIdentityProviderService.ConfirmForgotPassword');
    const body = JSON.parse(init.body as string);
    expect(body).toMatchObject({ ClientId: 'client1', Username: 'bob', ConfirmationCode: '123456', Password: 'NewPass1!' });
  });

  test('updatePassword sends ChangePassword with the access token', async () => {
    const fetchMock = jest.fn<(url: string, init: RequestInit) => Promise<Response>>(async () => fakeResponse(200, {}));
    (global as unknown as { fetch: unknown }).fetch = fetchMock;

    await updatePassword('https://e', 'at', { oldPassword: 'Old1!', newPassword: 'New1!' });

    const init = fetchMock.mock.calls[0][1] as RequestInit;
    const headers = init.headers as Record<string, string>;
    expect(headers['X-Amz-Target']).toBe('AWSCognitoIdentityProviderService.ChangePassword');
    const body = JSON.parse(init.body as string);
    expect(body).toMatchObject({ AccessToken: 'at', PreviousPassword: 'Old1!', ProposedPassword: 'New1!' });
  });

  test('updatePassword throws UserUnAuthenticatedException with no access token', async () => {
    await expect(updatePassword('https://e', '', { oldPassword: 'a', newPassword: 'b' }))
      .rejects.toBeInstanceOf(UserUnAuthenticatedException);
  });
});
