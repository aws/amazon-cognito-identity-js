import { CognitoAuth } from '../../src/auth';
import { memStore } from './env';
import type { CodesEnv } from './env';

interface Captured {
  code: string;
  trigger: string;
  at: string;
}

export interface Mailbox {
  waitForCode(username: string, options?: { trigger?: string; after?: number }): Promise<string>;
}

const sleep = (ms: number): Promise<void> => new Promise((resolve) => { setTimeout(resolve, ms); });

export async function openMailbox(env: CodesEnv): Promise<Mailbox> {
  const auth = new CognitoAuth(
    { userPoolId: env.userPoolId, clientId: env.clientId, region: env.region },
    memStore(),
  );
  await auth.signIn({ username: env.mailboxUser, password: env.mailboxPassword });

  const read = async (): Promise<Record<string, Captured>> => {
    const attributes = await auth.fetchUserAttributes();
    const raw = attributes['custom:codes'];
    if (!raw) return {};
    try {
      return JSON.parse(raw) as Record<string, Captured>;
    } catch {
      return {};
    }
  };

  return {
    async waitForCode(username, options = {}) {
      const after = options.after ?? 0;
      const deadline = Date.now() + 30_000;

      while (Date.now() < deadline) {
        const captured = (await read())[username];
        const fresh = captured && Date.parse(captured.at) >= after;
        const matches = !options.trigger || captured?.trigger === options.trigger;
        if (fresh && matches) return captured.code;
        await sleep(1000);
      }

      throw new Error(`no code captured for ${username}${options.trigger ? ` from ${options.trigger}` : ''}`);
    },
  };
}
