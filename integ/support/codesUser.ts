import { randomBytes } from 'node:crypto';
import { CognitoAuth } from '../../src/auth';
import { memStore } from './env';
import type { CodesEnv } from './env';
import type { Mailbox } from './mailbox';

export interface CodesUser {
  username: string;
  password: string;
  email: string;
  delete(): Promise<void>;
}

const REQUIRED_PREFIX = 'v10-sdk-integ-';

interface TrackedUser {
  username: string;
  password: string;
  at: number;
}

const tracked: TrackedUser[] = [];

export const settingsFor = (env: CodesEnv): { userPoolId: string; clientId: string; region: string } => ({
  userPoolId: env.userPoolId,
  clientId: env.clientId,
  region: env.region,
});

export function nameFor(prefix: string): string {
  return `${REQUIRED_PREFIX}${prefix}-${randomBytes(4).toString('hex')}`;
}

export function passwordFor(): string {
  return `Integ_${randomBytes(12).toString('base64url')}_1aA`;
}

export async function signUpUnconfirmed(
  env: CodesEnv,
  prefix: string,
): Promise<{ username: string; password: string; email: string; at: number }> {
  const username = nameFor(prefix);
  const password = passwordFor();
  const email = `${username}@example.com`;
  const at = Date.now();

  const out = await new CognitoAuth(settingsFor(env), memStore()).signUp({
    username,
    password,
    options: { userAttributes: { email } },
  });

  if (out.nextStep.signUpStep !== 'CONFIRM_SIGN_UP') {
    throw new Error(`expected CONFIRM_SIGN_UP, got ${out.nextStep.signUpStep}`);
  }

  tracked.push({ username, password, at });

  return { username, password, email, at };
}

export async function createConfirmedUser(
  env: CodesEnv,
  mailbox: Mailbox,
  prefix: string,
): Promise<CodesUser> {
  const { username, password, email, at } = await signUpUnconfirmed(env, prefix);

  const code = await mailbox.waitForCode(username, { trigger: 'CustomEmailSender_SignUp', after: at });
  await new CognitoAuth(settingsFor(env), memStore()).confirmSignUp({ username, confirmationCode: code });

  return {
    username,
    password,
    email,
    async delete() {
      const session = new CognitoAuth(settingsFor(env), memStore());
      await session.signIn({ username, password });
      await session.deleteUser();
    },
  };
}

export async function cleanupCodesUsers(env: CodesEnv, mailbox: Mailbox): Promise<void> {
  const pending = tracked.splice(0, tracked.length);

  for (const user of pending) {
    try {
      if (await deleteBySignIn(env, user)) continue;

      const code = await mailbox.waitForCode(user.username, {
        trigger: 'CustomEmailSender_SignUp',
        after: user.at,
      });
      await new CognitoAuth(settingsFor(env), memStore()).confirmSignUp({
        username: user.username,
        confirmationCode: code,
      });
      await deleteBySignIn(env, user);
    } catch {
      continue;
    }
  }
}

// Returns false when the user was never confirmed, so it could not sign in to delete itself.
async function deleteBySignIn(env: CodesEnv, user: TrackedUser): Promise<boolean> {
  const session = new CognitoAuth(settingsFor(env), memStore());
  const out = await session.signIn({ username: user.username, password: user.password });
  if (out.nextStep.signInStep === 'CONFIRM_SIGN_UP') return false;
  await session.deleteUser();
  return true;
}
