const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

const WINDOW_SECONDS = 30;

const decodeBase32 = (secret: string): Uint8Array => {
  const clean = secret.toUpperCase().replace(/[\s=]/g, '');
  const bytes: number[] = [];
  let value = 0;
  let bits = 0;
  for (const character of clean) {
    const index = BASE32.indexOf(character);
    if (index === -1) throw new Error(`not base32: ${secret}`);
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >>> bits) & 0xff);
    }
  }
  return new Uint8Array(bytes);
};

export const currentWindow = (): number => Math.floor(Date.now() / 1000 / WINDOW_SECONDS);

export async function totpCode(secret: string, window: number = currentWindow()): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    decodeBase32(secret).buffer as ArrayBuffer,
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign'],
  );

  const counter = new DataView(new ArrayBuffer(8));
  counter.setUint32(4, window);

  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, counter.buffer));
  const offset = mac[mac.length - 1] & 0x0f;
  const truncated = ((mac[offset] & 0x7f) << 24)
    | (mac[offset + 1] << 16)
    | (mac[offset + 2] << 8)
    | mac[offset + 3];

  return String(truncated % 1_000_000).padStart(6, '0');
}

export function codeMinter(secret: string): () => Promise<string> {
  const spent = new Set<number>();
  return async () => {
    while (spent.has(currentWindow())) {
      await new Promise((resolve) => setTimeout(resolve, 1000));
    }
    const window = currentWindow();
    spent.add(window);
    return totpCode(secret, window);
  };
}
