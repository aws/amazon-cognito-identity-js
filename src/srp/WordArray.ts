import { sdkError } from '../sdkError';

function cryptoSecureRandomInt(): number {
  if (typeof globalThis !== 'undefined' && globalThis.crypto?.getRandomValues) {
    return globalThis.crypto.getRandomValues(new Uint32Array(1))[0];
  }
  throw sdkError('No secure random number generator: globalThis.crypto.getRandomValues is not available', 'MissingPolyfill', "In React Native, import 'react-native-get-random-values' before the SDK. In Node, use version 20 or later.");
}

function hexStringify(wordArray: WordArray): string {
  const words = wordArray.words;
  const sigBytes = wordArray.sigBytes;
  const hexChars: string[] = [];
  for (let i = 0; i < sigBytes; i++) {
    const bite = (words[i >>> 2] >>> (24 - (i % 4) * 8)) & 0xff;
    hexChars.push((bite >>> 4).toString(16));
    hexChars.push((bite & 0x0f).toString(16));
  }
  return hexChars.join('');
}

export default class WordArray {
  words: number[];
  sigBytes: number;

  constructor(words?: number[], sigBytes?: number) {
    this.words = words || [];
    this.sigBytes = sigBytes !== undefined ? sigBytes : this.words.length * 4;
  }

  random(nBytes: number): WordArray {
    const words: number[] = [];
    for (let i = 0; i < nBytes; i += 4) {
      words.push(cryptoSecureRandomInt());
    }
    return new WordArray(words, nBytes);
  }

  toString(): string {
    return hexStringify(this);
  }
}
