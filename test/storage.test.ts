import { resolveStorage, inMemoryStorageAdapter, createNamespacedStorage } from '../src/storage';
import type { StorageAdapter } from '../src/types';

describe('resolveStorage', () => {
  test('returns the adapter object when one is passed', () => {
    const custom: StorageAdapter = {
      getItem: async () => 'x',
      setItem: async () => {},
      removeItem: async () => {},
    };
    expect(resolveStorage(custom)).toBe(custom);
  });

  test('defaults to an in-memory adapter when not in a browser', async () => {
    // the node test environment has no window, exercising the non-browser default
    const s = resolveStorage();
    await s.setItem('k', 'v');
    expect(await s.getItem('k')).toBe('v');
    await s.removeItem('k');
    expect(await s.getItem('k')).toBeNull();
  });

  test('gives each caller its own in-memory store, so two instances cannot read each other', async () => {
    const first = resolveStorage();
    const second = resolveStorage();

    await first.setItem('accessToken', 'alice');
    expect(await second.getItem('accessToken')).toBeNull();

    await second.setItem('accessToken', 'bob');
    expect(await first.getItem('accessToken')).toBe('alice');
  });
});

describe('inMemoryStorageAdapter', () => {
  test('stores, reads, and clears values', async () => {
    await inMemoryStorageAdapter.setItem('k', 'v');
    expect(await inMemoryStorageAdapter.getItem('k')).toBe('v');
    await inMemoryStorageAdapter.removeItem('k');
    expect(await inMemoryStorageAdapter.getItem('k')).toBeNull();
  });
});

describe('createNamespacedStorage', () => {
  test('prefixes keys on the underlying adapter', async () => {
    const store = new Map<string, string>();
    const backing: StorageAdapter = {
      getItem: async (k) => store.get(k) ?? null,
      setItem: async (k, v) => { store.set(k, v); },
      removeItem: async (k) => { store.delete(k); },
    };
    const ns = createNamespacedStorage(backing, 'CognitoAuth.client1');

    await ns.setItem('idToken', 'abc');
    expect(store.has('CognitoAuth.client1.idToken')).toBe(true);
    expect(await ns.getItem('idToken')).toBe('abc');

    await ns.removeItem('idToken');
    expect(store.has('CognitoAuth.client1.idToken')).toBe(false);
  });
});
