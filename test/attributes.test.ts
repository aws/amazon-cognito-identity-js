import { jest } from '@jest/globals';
import {
  fetchUserAttributes,
  updateUserAttribute,
  updateUserAttributes,
  deleteUserAttributes,
  sendUserAttributeVerificationCode,
  confirmUserAttribute,
} from '../src/methods/attributes';
import { UserUnAuthenticatedException } from '../src/types';

function fakeResponse(status: number, body: unknown): Response {
  return { ok: status === 200, status, headers: new Headers(), json: async () => body } as Response;
}

function mockFetch(body: unknown) {
  const fn = jest.fn(async () => fakeResponse(200, body));
  (global as unknown as { fetch: unknown }).fetch = fn;
  return fn;
}

function reqOf(fn: ReturnType<typeof jest.fn>) {
  const init = fn.mock.calls[0][1] as RequestInit;
  return {
    target: (init.headers as Record<string, string>)['X-Amz-Target'],
    body: JSON.parse(init.body as string) as Record<string, any>,
  };
}

describe('attribute methods', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  test('fetchUserAttributes maps GetUser attributes to name/value pairs', async () => {
    const fn = mockFetch({
      UserAttributes: [
        { Name: 'email', Value: 'b@x.com' },
        { Name: 'email_verified', Value: 'true' },
      ],
    });
    const out = await fetchUserAttributes('https://e', 'at');
    const { target, body } = reqOf(fn);
    expect(target).toBe('AWSCognitoIdentityProviderService.GetUser');
    expect(body.AccessToken).toBe('at');
    expect(out).toEqual({ email: 'b@x.com', email_verified: 'true' });
  });

  test('updateUserAttribute updates a single attribute with no delivery -> DONE', async () => {
    const fn = mockFetch({});
    const out = await updateUserAttribute('https://e', 'at', { userAttribute: { attributeKey: 'nickname', value: 'bo' } });
    const { target, body } = reqOf(fn);
    expect(target).toBe('AWSCognitoIdentityProviderService.UpdateUserAttributes');
    expect(body.UserAttributes).toEqual([{ Name: 'nickname', Value: 'bo' }]);
    expect(out.isUpdated).toBe(true);
    expect(out.nextStep.updateAttributeStep).toBe('DONE');
  });

  test('updateUserAttribute forwards options.clientMetadata as ClientMetadata', async () => {
    const fn = mockFetch({});
    await updateUserAttribute('https://e', 'at', {
      userAttribute: { attributeKey: 'nickname', value: 'bo' },
      options: { clientMetadata: { source: 'profile' } },
    });
    const { body } = reqOf(fn);
    expect(body.ClientMetadata).toEqual({ source: 'profile' });
  });

  test('updateUserAttributes sends all attributes and maps per-attribute next steps', async () => {
    const fn = mockFetch({
      CodeDeliveryDetailsList: [{ AttributeName: 'email', DeliveryMedium: 'EMAIL', Destination: 'b***@x.com' }],
    });
    const out = await updateUserAttributes('https://e', 'at', {
      userAttributes: { email: 'b@x.com', nickname: 'bo' },
    });

    const { target, body } = reqOf(fn);
    expect(target).toBe('AWSCognitoIdentityProviderService.UpdateUserAttributes');
    expect(body.AccessToken).toBe('at');
    expect(body.UserAttributes).toEqual([
      { Name: 'email', Value: 'b@x.com' },
      { Name: 'nickname', Value: 'bo' },
    ]);

    // email has a delivery -> needs confirmation; nickname updated outright
    expect(out.email.isUpdated).toBe(false);
    expect(out.email.nextStep.updateAttributeStep).toBe('CONFIRM_ATTRIBUTE_WITH_CODE');
    expect(out.email.nextStep.codeDeliveryDetails).toEqual({ destination: 'b***@x.com', deliveryMedium: 'EMAIL', attributeName: 'email' });
    expect(out.nickname.isUpdated).toBe(true);
    expect(out.nickname.nextStep.updateAttributeStep).toBe('DONE');
  });

  test('deleteUserAttributes sends UserAttributeNames', async () => {
    const fn = mockFetch({});
    await deleteUserAttributes('https://e', 'at', { userAttributeKeys: ['nickname', 'birthdate'] });
    const { target, body } = reqOf(fn);
    expect(target).toBe('AWSCognitoIdentityProviderService.DeleteUserAttributes');
    expect(body.UserAttributeNames).toEqual(['nickname', 'birthdate']);
  });

  test('sendUserAttributeVerificationCode returns parsed delivery details', async () => {
    const fn = mockFetch({ CodeDeliveryDetails: { AttributeName: 'email', DeliveryMedium: 'EMAIL', Destination: 'b***@x.com' } });
    const out = await sendUserAttributeVerificationCode('https://e', 'at', { userAttributeKey: 'email' });
    const { target, body } = reqOf(fn);
    expect(target).toBe('AWSCognitoIdentityProviderService.GetUserAttributeVerificationCode');
    expect(body.AttributeName).toBe('email');
    expect(out).toEqual({ destination: 'b***@x.com', deliveryMedium: 'EMAIL', attributeName: 'email' });
  });

  test('confirmUserAttribute sends AttributeName and Code', async () => {
    const fn = mockFetch({});
    await confirmUserAttribute('https://e', 'at', { userAttributeKey: 'email', confirmationCode: '123456' });
    const { target, body } = reqOf(fn);
    expect(target).toBe('AWSCognitoIdentityProviderService.VerifyUserAttribute');
    expect(body.AttributeName).toBe('email');
    expect(body.Code).toBe('123456');
  });

  test('throws the typed error when not signed in', async () => {
    await expect(deleteUserAttributes('https://e', '', { userAttributeKeys: ['x'] })).rejects.toThrow(UserUnAuthenticatedException);
  });
});
