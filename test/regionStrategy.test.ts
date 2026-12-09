import { jest } from '@jest/globals';
import { RegionStrategy } from '../src/mrr/regionStrategy';
import type { MRRConfig } from '../src/types';

describe('RegionStrategy', () => {
  test('without mrrConfig nothing is covered and every call routes to the primary', async () => {
    const s = new RegionStrategy('us-east-1');
    expect(s.covers('fetchUserAttributes')).toBe(false);
    await expect(s.routeRegion('signIn')).resolves.toBe('us-east-1');
  });

  test('covers only the listed operations', () => {
    const s = new RegionStrategy('us-east-1', { operations: ['fetchUserAttributes', 'signIn'], failoverRegion: () => 'us-west-2' });
    expect(s.covers('fetchUserAttributes')).toBe(true);
    expect(s.covers('signIn')).toBe(true);
    expect(s.covers('updatePassword')).toBe(false);
  });

  test('failoverRegion passes the operation, primary region, failed region, and status code', async () => {
    const failoverRegion = jest.fn(async () => 'us-west-2');
    const s = new RegionStrategy('us-east-1', { operations: ['updatePassword'], failoverRegion });
    await expect(s.failoverRegion('updatePassword', 'us-east-1', 503)).resolves.toBe('us-west-2');
    expect(failoverRegion).toHaveBeenCalledWith({ operation: 'updatePassword', primaryRegion: 'us-east-1', failedRegion: 'us-east-1', statusCode: 503 });
  });

  test('routeRegion passes the operation and primary region, and an empty answer means the primary', async () => {
    const routeRegion = jest.fn(async (): Promise<string | undefined> => undefined);
    const s = new RegionStrategy('us-east-1', { operations: [], failoverRegion: () => 'us-west-2', routeRegion });
    await expect(s.routeRegion('signIn')).resolves.toBe('us-east-1');
    expect(routeRegion).toHaveBeenCalledWith({ operation: 'signIn', primaryRegion: 'us-east-1' });
    routeRegion.mockResolvedValueOnce('us-west-2');
    await expect(s.routeRegion('signIn')).resolves.toBe('us-west-2');
  });

  test('without routeRegion every call routes to the primary', async () => {
    const s = new RegionStrategy('us-east-1', { operations: ['signIn'], failoverRegion: () => 'us-west-2' });
    await expect(s.routeRegion('signIn')).resolves.toBe('us-east-1');
  });

  test('operations are read once at construction', () => {
    const config: MRRConfig = { operations: ['fetchUserAttributes'], failoverRegion: () => 'us-west-2' };
    const s = new RegionStrategy('us-east-1', config);
    config.operations.push('fetchMFAPreference');
    expect(s.covers('fetchMFAPreference')).toBe(false);
  });

  test('a missing failoverRegion throws', () => {
    expect(() => new RegionStrategy('us-east-1', { operations: [] } as unknown as MRRConfig)).toThrow('failoverRegion');
  });

  test('a routeRegion that is not a function throws', () => {
    expect(() => new RegionStrategy('us-east-1', { operations: [], failoverRegion: () => 'us-west-2', routeRegion: 'us-west-2' } as unknown as MRRConfig)).toThrow('routeRegion');
  });
});
