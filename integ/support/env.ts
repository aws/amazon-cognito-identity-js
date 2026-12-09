export interface IntegEnv {
  userPoolId: string;
  clientId: string;
  region: string;
  username: string;
  password: string;
  secretClientId?: string;
  clientSecret?: string;
  replicaRegion?: string;
  totpSecret?: string;
}

function required(name: string): string {
  const value = process.env[name];
  if (!value) {
    throw new Error(
      `${name} is not set. Integration tests need a real user pool. `
      + 'The pool needs optional TOTP MFA, a PreSignUp trigger that auto-confirms users, '
      + 'PreventUserExistenceErrors ENABLED, and app clients with ALLOW_USER_AUTH, SRP, password, '
      + 'custom auth and refresh flows (one without a secret, one with). '
      + `Required: E2E_POOL, E2E_CLIENT, E2E_USER, E2E_PASSWORD. `
      + 'The code-confirmation suites also need E2E_CODES_POOL, E2E_CODES_CLIENT, '
      + 'E2E_MAILBOX_USER and E2E_MAILBOX_PASSWORD. '
      + 'The device suite needs E2E_DEVICES_POOL and E2E_DEVICES_CLIENT.',
    );
  }
  return value;
}

export function integEnv(): IntegEnv {
  const userPoolId = required('E2E_POOL');
  return {
    userPoolId,
    clientId: required('E2E_CLIENT'),
    region: userPoolId.split('_')[0],
    username: required('E2E_USER'),
    password: required('E2E_PASSWORD'),
    secretClientId: process.env['E2E_SECRET_CLIENT'],
    clientSecret: process.env['E2E_SECRET'],
    replicaRegion: process.env['E2E_REPLICA_REGION'],
    totpSecret: process.env['E2E_TOTP_SECRET'],
  };
}

export interface DevicesEnv {
  userPoolId: string;
  clientId: string;
  region: string;
}

export function devicesEnv(): DevicesEnv {
  const userPoolId = required('E2E_DEVICES_POOL');
  return {
    userPoolId,
    clientId: required('E2E_DEVICES_CLIENT'),
    region: userPoolId.split('_')[0],
  };
}

export interface CodesEnv {
  userPoolId: string;
  clientId: string;
  region: string;
  mailboxUser: string;
  mailboxPassword: string;
}

export function codesEnv(): CodesEnv {
  const userPoolId = required('E2E_CODES_POOL');
  return {
    userPoolId,
    clientId: required('E2E_CODES_CLIENT'),
    region: userPoolId.split('_')[0],
    mailboxUser: required('E2E_MAILBOX_USER'),
    mailboxPassword: required('E2E_MAILBOX_PASSWORD'),
  };
}

/** A fresh in-memory store, so no test inherits another's tokens. */
export function memStore() {
  const store = new Map<string, string>();
  return {
    getItem: async (key: string) => store.get(key) ?? null,
    setItem: async (key: string, value: string) => { store.set(key, value); },
    removeItem: async (key: string) => { store.delete(key); },
  };
}
