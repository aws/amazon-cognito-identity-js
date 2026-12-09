import type { StorageAdapter } from './types';

class WebStorageAdapter implements StorageAdapter {
  constructor(private readonly getStore: () => Storage) {}

  async getItem(key: string): Promise<string | null> {
    return this.getStore().getItem(key);
  }

  async setItem(key: string, value: string): Promise<void> {
    this.getStore().setItem(key, value);
  }

  async removeItem(key: string): Promise<void> {
    this.getStore().removeItem(key);
  }
}

/**
 * In memory
 */
class InMemoryStorageAdapter implements StorageAdapter {
  private store = new Map<string, string>();

  async getItem(key: string): Promise<string | null> {
    return this.store.get(key) ?? null;
  }

  async setItem(key: string, value: string): Promise<void> {
    this.store.set(key, value);
  }

  async removeItem(key: string): Promise<void> {
    this.store.delete(key);
  }
}

/** Keeps tokens in `localStorage`, so they survive closing the browser. The browser default. */
export const localStorageAdapter: StorageAdapter = new WebStorageAdapter(() => localStorage);

/** Keeps tokens in `sessionStorage`, so they are cleared when the tab closes. */
export const sessionStorageAdapter: StorageAdapter = new WebStorageAdapter(() => sessionStorage);

/** Keeps tokens in memory, shared by the whole process. Don't use it on a server. */
export const inMemoryStorageAdapter: StorageAdapter = new InMemoryStorageAdapter();

export function resolveStorage(preference?: StorageAdapter): StorageAdapter {
  if (preference) return preference;
  const isBrowser = typeof window !== 'undefined' && typeof window.localStorage !== 'undefined';
  return isBrowser ? localStorageAdapter : new InMemoryStorageAdapter();
}

/** Wraps `storage` so every key starts with `namespace.`. */
export function createNamespacedStorage(storage: StorageAdapter, namespace: string): StorageAdapter {
  const prefix = `${namespace}.`;
  return {
    getItem: (key) => storage.getItem(prefix + key),
    setItem: (key, value) => storage.setItem(prefix + key, value),
    removeItem: (key) => storage.removeItem(prefix + key),
  };
}

export const AUTH_KEY_PREFIX = 'CognitoIdentityServiceProvider';

export function createUserPoolStorage(storage: StorageAdapter, clientId: string): StorageAdapter {
  const clientPrefix = `${AUTH_KEY_PREFIX}.${clientId}`;
  const lastAuthUserKey = `${clientPrefix}.LastAuthUser`;
  const keyFor = async (key: string): Promise<string> => {
    if (key === 'LastAuthUser') return lastAuthUserKey;
    const lastAuthUser = (await storage.getItem(lastAuthUserKey)) ?? 'username';
    return `${clientPrefix}.${lastAuthUser}.${key}`;
  };
  return {
    getItem: async (key) => storage.getItem(await keyFor(key)),
    setItem: async (key, value) => storage.setItem(await keyFor(key), value),
    removeItem: async (key) => storage.removeItem(await keyFor(key)),
  };
}
