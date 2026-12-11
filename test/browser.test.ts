import { readFileSync, readdirSync, statSync } from 'fs';
import { join } from 'path';
import { CrossTabSync, TokenEvent } from '../src/browser/index';
import { defaultCrossTabSync } from '../src/crossTab';
import { CognitoAuth } from '../src/auth';
import { inMemoryStorageAdapter } from '../src/storage';

// `buffer` is absent on purpose. It is a declared dependency, so the bare
// specifier resolves to the npm polyfill in a bundler and to Node's own module
// in Node. The dependency test below is what keeps that true.
const NODE_BUILTINS = /from\s+['"](node:)?(crypto|fs|path|os|util|stream|http|https|net|tls|child_process|zlib|url)['"]|import\(\s*['"](node:)?(crypto|fs|path|os|util|stream|http|https|net|tls|child_process|zlib|url)['"]\s*\)/;

describe('CrossTabSync', () => {
  test('broadcast without an active channel does not throw', () => {
    const sync = new CrossTabSync('client1');
    expect(() => sync.broadcast({ type: 'SIGN_OUT', clientId: 'client1' })).not.toThrow();
    sync.stop();
  });

  test('delivers a broadcast to another instance on the same channel', async () => {
    if (typeof BroadcastChannel === 'undefined') return;
    const sender = new CrossTabSync('client1');
    const receiver = new CrossTabSync('client1');

    const received = new Promise<TokenEvent>((resolve) => {
      receiver.start((e) => resolve(e));
    });
    sender.start(() => {});
    sender.broadcast({ type: 'TOKEN_UPDATE', clientId: 'client1' });

    const event = await Promise.race([
      received,
      new Promise<TokenEvent>((_, reject) => setTimeout(() => reject(new Error('timeout')), 1000)),
    ]);
    expect(event).toEqual({ type: 'TOKEN_UPDATE', clientId: 'client1' });

    sender.stop();
    receiver.stop();
  });

  test('stop() closes the channel so no further messages arrive', async () => {
    if (typeof BroadcastChannel === 'undefined') return;
    const sender = new CrossTabSync('client1');
    const receiver = new CrossTabSync('client1');

    let count = 0;
    receiver.start(() => { count += 1; });
    sender.start(() => {});
    receiver.stop();

    sender.broadcast({ type: 'SIGN_OUT', clientId: 'client1' });
    await new Promise((r) => setTimeout(r, 100));

    expect(count).toBe(0);
    sender.stop();
  });
});

function sourceFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? sourceFiles(path) : path.endsWith('.ts') ? [path] : [];
  });
}

describe('edge-safe sources', () => {
  test('no Node built-in imports anywhere in src', () => {
    const offenders = sourceFiles('src')
      .filter((file) => NODE_BUILTINS.test(readFileSync(file, 'utf8')));
    expect(offenders).toEqual([]);
  });

  test('every bare specifier src imports is a declared dependency, so it always resolves', () => {
    const pkg = JSON.parse(readFileSync('package.json', 'utf8')) as { dependencies?: Record<string, string> };
    const imported = new Set(sourceFiles('src').flatMap((file) =>
      [...readFileSync(file, 'utf8').matchAll(/^(?:import|export|\})[^'"\n]*?from\s+['"]([^./'"][^'"]*)['"]/gm)]
        .map(([, specifier]) => specifier.split('/').slice(0, specifier.startsWith('@') ? 2 : 1).join('/'))));
    expect([...imported].sort()).toEqual(['@aws-crypto/sha256-js', 'aws-jwt-verify']);
    expect(Object.keys(pkg.dependencies ?? {}).sort()).toEqual([...imported, 'buffer'].sort());
  });

  test('no Buffer anywhere in src, so browsers and React Native need no polyfill', () => {
    const offenders = sourceFiles('src')
      .filter((file) => /\bBuffer\.|from\s+['"]buffer['"]/.test(readFileSync(file, 'utf8')));
    expect(offenders).toEqual([]);
  });

  test('dynamic imports are relative only', () => {
    const offenders = sourceFiles('src')
      .filter((file) => /import\(\s*['"][^./]/.test(readFileSync(file, 'utf8')));
    expect(offenders).toEqual([]);
  });
});

describe('cross-tab sync is on by default in a browser', () => {
  const CONFIG = { userPoolId: 'us-east-1_abc', clientId: 'client1', region: 'us-east-1' };
  const globals = global as unknown as { window?: unknown; BroadcastChannel?: unknown };
  let realWindow: unknown;
  let realChannel: unknown;
  let opened: string[];

  beforeEach(() => {
    realWindow = globals.window;
    realChannel = globals.BroadcastChannel;
    opened = [];
    globals.BroadcastChannel = class {
      onmessage: unknown = null;
      constructor(name: string) { opened.push(name); }
      postMessage() {}
      close() {}
    };
  });

  afterEach(() => {
    globals.window = realWindow;
    globals.BroadcastChannel = realChannel;
  });

  test('defaultCrossTabSync returns nothing when there is no window', () => {
    delete globals.window;
    expect(defaultCrossTabSync('client1')).toBeUndefined();
  });

  test('defaultCrossTabSync returns a syncer when there is a window', () => {
    globals.window = {};
    expect(defaultCrossTabSync('client1')).toBeInstanceOf(CrossTabSync);
  });

  test('a browser CognitoAuth opens the channel without being asked', () => {
    globals.window = {};
    new CognitoAuth(CONFIG, inMemoryStorageAdapter);
    expect(opened).toEqual(['CognitoAuth.client1']);
  });

  test('passing false opts out', () => {
    globals.window = {};
    new CognitoAuth(CONFIG, inMemoryStorageAdapter, false);
    expect(opened).toEqual([]);
  });

  test('an explicit syncer is still honoured', () => {
    globals.window = {};
    new CognitoAuth(CONFIG, inMemoryStorageAdapter, new CrossTabSync('custom'));
    expect(opened).toEqual(['CognitoAuth.custom']);
  });

  test('no window means no channel, so servers are unaffected', () => {
    delete globals.window;
    new CognitoAuth(CONFIG, inMemoryStorageAdapter);
    expect(opened).toEqual([]);
  });

  test('forRequest scopes do not open channels', () => {
    globals.window = {};
    const auth = new CognitoAuth(CONFIG, inMemoryStorageAdapter);
    opened.length = 0;
    auth.forRequest(inMemoryStorageAdapter);
    expect(opened).toEqual([]);
  });
});

describe('CrossTabSync is reachable from the main entry', () => {
  test('both entry points expose the same class', async () => {
    const main = await import('../src/index');
    const browser = await import('../src/browser/index');
    expect(main.CrossTabSync).toBe(browser.CrossTabSync);
  });

  test('the browser entry re-exports the main createCognitoAuth, not a second one', async () => {
    const main = await import('../src/index');
    const browser = await import('../src/browser/index');
    expect(browser.createCognitoAuth).toBe(main.createCognitoAuth);
  });
});

describe('dispose releases the channel the constructor opened', () => {
  const CONFIG = { userPoolId: 'us-east-1_abc', clientId: 'client1', region: 'us-east-1' };
  const globals = global as unknown as { window?: unknown; BroadcastChannel?: unknown };
  let realWindow: unknown;
  let realChannel: unknown;
  let closed: number;

  beforeEach(() => {
    realWindow = globals.window;
    realChannel = globals.BroadcastChannel;
    closed = 0;
    globals.BroadcastChannel = class {
      onmessage: unknown = null;
      constructor(public name: string) {}
      postMessage() {}
      close() { closed += 1; }
    };
    globals.window = {};
  });

  afterEach(() => {
    globals.window = realWindow;
    globals.BroadcastChannel = realChannel;
  });

  test('dispose closes it', () => {
    const auth = new CognitoAuth(CONFIG, inMemoryStorageAdapter);
    expect(closed).toBe(0);
    auth.dispose();
    expect(closed).toBe(1);
  });

  test('dispose is safe to call twice', () => {
    const auth = new CognitoAuth(CONFIG, inMemoryStorageAdapter);
    auth.dispose();
    expect(() => auth.dispose()).not.toThrow();
  });

  test('dispose stops listeners firing', async () => {
    const auth = new CognitoAuth(CONFIG, inMemoryStorageAdapter);
    const seen: string[] = [];
    auth.listen(({ event }) => { seen.push(event); });
    auth.dispose();
    await auth.signOut();
    expect(seen).toEqual([]);
  });

  test('dispose works on an instance that never opened a channel', () => {
    const auth = new CognitoAuth(CONFIG, inMemoryStorageAdapter, false);
    expect(() => auth.dispose()).not.toThrow();
    expect(closed).toBe(0);
  });
});

describe('cross-tab sync where BroadcastChannel is missing', () => {
  const CONFIG = { userPoolId: 'us-east-1_abc', clientId: 'client1', region: 'us-east-1' };
  const globals = global as unknown as { window?: unknown; BroadcastChannel?: unknown };
  let realWindow: unknown;
  let realChannel: unknown;

  beforeEach(() => {
    realWindow = globals.window;
    realChannel = globals.BroadcastChannel;
    globals.window = {};
    delete globals.BroadcastChannel;
  });

  afterEach(() => {
    globals.window = realWindow;
    globals.BroadcastChannel = realChannel;
  });

  test('defaultCrossTabSync returns nothing', () => {
    expect(defaultCrossTabSync('client1')).toBeUndefined();
  });

  test('an explicit syncer starts without throwing and stays inert', () => {
    const sync = new CrossTabSync('client1');
    expect(() => sync.start(() => {})).not.toThrow();
    expect(() => sync.broadcast({ type: 'SIGN_OUT', clientId: 'client1' })).not.toThrow();
    expect(() => sync.stop()).not.toThrow();
  });

  test('constructing CognitoAuth is unaffected', () => {
    expect(() => new CognitoAuth(CONFIG, inMemoryStorageAdapter)).not.toThrow();
  });
});

describe('the cross-tab channel does not keep Node running', () => {
  const globals = global as unknown as { BroadcastChannel?: unknown };
  let realChannel: unknown;
  let unrefs: number;

  beforeEach(() => {
    realChannel = globals.BroadcastChannel;
    unrefs = 0;
    globals.BroadcastChannel = class {
      onmessage: unknown = null;
      postMessage() {}
      close() {}
      unref() { unrefs += 1; }
    };
  });

  afterEach(() => { globals.BroadcastChannel = realChannel; });

  test('start unrefs the channel it opens', () => {
    const sync = new CrossTabSync('client1');
    sync.start(() => {});
    expect(unrefs).toBe(1);
    sync.stop();
  });
});
