import { createLongMemoryStorage } from '../src/longMemory';

describe('createLongMemoryStorage', () => {
  test('round-trips and overwrites values through longmemory', async () => {
    const storage = await createLongMemoryStorage();
    try {
      await storage.setItem('idToken', 'header.payload.signature');
      expect(await storage.getItem('idToken')).toBe('header.payload.signature');

      await storage.setItem('idToken', 'updated.payload.signature');
      expect(await storage.getItem('idToken')).toBe('updated.payload.signature');
      expect(await storage.getItem('missing')).toBeNull();
    } finally {
      await storage.close();
    }
  });

  test('keeps keys separate and treats removeItem as a deletion', async () => {
    const storage = await createLongMemoryStorage();
    try {
      await storage.setItem('accessToken', 'alice access');
      await storage.setItem('refreshToken', 'alice refresh');

      expect(await storage.getItem('accessToken')).toBe('alice access');
      expect(await storage.getItem('refreshToken')).toBe('alice refresh');

      await storage.removeItem('accessToken');
      expect(await storage.getItem('accessToken')).toBeNull();
      expect(await storage.getItem('refreshToken')).toBe('alice refresh');
    } finally {
      await storage.close();
    }
  });

  test('preserves values that need URI encoding', async () => {
    const storage = await createLongMemoryStorage({ user_id: 'alice' });
    try {
      const value = 'a b;c/d?e=f&g#h%20';
      await storage.setItem('CognitoIdentityServiceProvider.client1.alice.idToken', value);
      expect(await storage.getItem('CognitoIdentityServiceProvider.client1.alice.idToken')).toBe(value);
    } finally {
      await storage.close();
    }
  });
});
