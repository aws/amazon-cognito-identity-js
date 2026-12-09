import { randomBytes } from 'node:crypto';
import { CognitoAuth } from '../../src/auth';
import { memStore } from './env';

export interface TestUser {
  username: string;
  password: string;
  email: string;
  delete(): Promise<void>;
}

export interface TestUserConfig {
  userPoolId: string;
  clientId: string;
  region: string;
}

export interface CreateTestUserOptions {
  prefix?: string;
  attributes?: Record<string, string>;
}

// Must match the pool's pre-sign-up Lambda, which rejects other usernames.
const REQUIRED_PREFIX = 'v10-sdk-integ-';

const suffix = (): string => randomBytes(4).toString('hex');

export async function createTestUser(
  config: TestUserConfig,
  options: CreateTestUserOptions = {},
): Promise<TestUser> {
  const username = `${REQUIRED_PREFIX}${options.prefix ?? 'integ'}-${suffix()}`;
  const password = `Integ_${randomBytes(12).toString('base64url')}_1aA`;
  const email = `integ-${suffix()}@example.com`;

  await new CognitoAuth(config, memStore()).signUp({
    username,
    password,
    options: {
      userAttributes: { email, ...(options.attributes ?? {}) },
    },
  });

  return {
    username,
    password,
    email,
    async delete() {
      for (let attempt = 0; ; attempt += 1) {
        try {
          const session = new CognitoAuth(config, memStore());
          await session.signIn({ username, password });
          await session.deleteUser();
          return;
        } catch (error) {
          const revoked = (error as Error).message?.includes('revoked');
          if (!revoked || attempt >= 2) throw error;
          await new Promise((resolve) => { setTimeout(resolve, 1000); });
        }
      }
    },
  };
}
