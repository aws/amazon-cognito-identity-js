import { jest } from '@jest/globals';
import { AuthenticationHelper, BigInteger } from '../src/srp/index';

describe('AuthenticationHelper (SRP)', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  test('getLargeAValue reuses the constructor precompute instead of computing A twice', async () => {
    const modPow = jest.spyOn(BigInteger.prototype, 'modPow');
    const helper = new AuthenticationHelper('testpool');
    // Same pattern as auth.ts: await right after construction, before the precompute settles.
    const a1 = await helper.getLargeAValue();
    const a2 = await helper.getLargeAValue();

    expect(modPow).toHaveBeenCalledTimes(1);
    expect(a2.toString(16)).toBe(a1.toString(16));
  });

  test('a failed precompute surfaces on the awaited call and the next call computes A again', async () => {
    const modPow = jest.spyOn(BigInteger.prototype, 'modPow')
      .mockRejectedValueOnce(new Error('modPow failed'));
    const helper = new AuthenticationHelper('testpool');

    await expect(helper.getLargeAValue()).rejects.toThrow('modPow failed');

    const a = await helper.getLargeAValue();
    expect(/^[0-9a-f]+$/i.test(a.toString(16))).toBe(true);
    expect(modPow).toHaveBeenCalledTimes(2);
  });

  test('getLargeAValue returns a valid hex value and is cached per instance', async () => {
    const helper = new AuthenticationHelper('testpool');
    const a1 = await helper.getLargeAValue();
    const hex = a1.toString(16);
    expect(hex.length).toBeGreaterThan(0);
    expect(/^[0-9a-f]+$/i.test(hex)).toBe(true);

    const a2 = await helper.getLargeAValue();
    expect(a2.toString(16)).toBe(hex);
  });

  test('padHex prepends 00 when the most significant bit is set and pads to even length', () => {
    const helper = new AuthenticationHelper('testpool');
    expect(helper.padHex(new BigInteger('8f', 16))).toBe('008f'); // MSB set -> prepend 00
    expect(helper.padHex(new BigInteger('7f', 16))).toBe('7f');   // MSB clear -> unchanged
    expect(helper.padHex(new BigInteger('f', 16))).toBe('0f');    // odd length -> left-padded
  });

  test('getPasswordAuthenticationKey derives a 16-byte key and is deterministic per instance', async () => {
    const helper = new AuthenticationHelper('testpool');
    await helper.getLargeAValue();
    const serverB = new BigInteger('abc123def456', 16);
    const salt = new BigInteger('deadbeef', 16);

    const key1 = await helper.getPasswordAuthenticationKey('bob', 'pw', serverB, salt);
    expect(key1).toHaveLength(16);

    const key2 = await helper.getPasswordAuthenticationKey('bob', 'pw', serverB, salt);
    expect(Buffer.from(key2)).toEqual(Buffer.from(key1));
  });

  test('getPasswordAuthenticationKey rejects a zero B value', async () => {
    const helper = new AuthenticationHelper('testpool');
    await helper.getLargeAValue();
    await expect(helper.getPasswordAuthenticationKey('bob', 'pw', new BigInteger('0', 16), new BigInteger('1', 16)))
      .rejects.toThrow('B cannot be zero.');
  });
});
