import { CognitoAuth } from '../src/auth';
import { integEnv, memStore } from './support/env';
import { createTestUser } from './support/users';
import type { TestUser } from './support/users';

const env = integEnv();
const config = { userPoolId: env.userPoolId, clientId: env.clientId, region: env.region };

const byName = async (auth: CognitoAuth): Promise<Partial<Record<string, string>>> => auth.fetchUserAttributes();

describe('user attributes against a real user pool', () => {
  let user: TestUser;
  let auth: CognitoAuth;

  beforeAll(async () => {
    user = await createTestUser(config, { prefix: 'attr', attributes: { nickname: 'before' } });
    auth = new CognitoAuth(config, memStore());
    await auth.signIn({ username: user.username, password: user.password });
  }, 60000);

  afterAll(async () => {
    await user?.delete();
  }, 60000);

  test('the attribute set at sign-up comes back', async () => {
    expect((await byName(auth))['nickname']).toBe('before');
  });

  test('updateUserAttribute changes one attribute without a verification step', async () => {
    const out = await auth.updateUserAttribute({ userAttribute: { attributeKey: 'nickname', value: 'after' } });

    expect(out.isUpdated).toBe(true);
    expect(out.nextStep.updateAttributeStep).toBe('DONE');
    expect((await byName(auth))['nickname']).toBe('after');
  });

  test('updateUserAttributes changes several at once', async () => {
    const out = await auth.updateUserAttributes({
      userAttributes: { nickname: 'both', given_name: 'Jo' },
    });

    expect(Object.keys(out).sort()).toEqual(['given_name', 'nickname']);

    const attributes = await byName(auth);
    expect(attributes['nickname']).toBe('both');
    expect(attributes['given_name']).toBe('Jo');
  });

  test('sendUserAttributeVerificationCode says where the code went', async () => {
    const details = await auth.sendUserAttributeVerificationCode({ userAttributeKey: 'email' });

    expect(details.deliveryMedium).toBe('EMAIL');
    expect(details.attributeName).toBe('email');
    expect(details.destination).toContain('@');
  });

  test('deleteUserAttributes removes an attribute', async () => {
    await auth.deleteUserAttributes({ userAttributeKeys: ['nickname'] });

    const attributes = await byName(auth);
    expect(attributes['nickname']).toBeUndefined();
    expect(attributes['given_name']).toBe('Jo');
  });
});
