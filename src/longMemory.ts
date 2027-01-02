import type { StorageAdapter } from './types';

/**
 * Options passed through to `createMemory` from the official `longmemory`
 * package. All are optional; without `store` the memory is in-process and needs
 * no service. The persistent form uses `store: 'sqlite'` and `db_path`.
 */
export interface LongMemoryStorageOptions {
  store?: 'sqlite';
  db_path?: string;
  tenant_id?: string;
  user_id?: string;
}

/** A `StorageAdapter` that also exposes `close` so callers can release LongMemory. */
export interface LongMemoryStorageAdapter extends StorageAdapter {
  close(): Promise<void>;
}

interface MemoryItem {
  node?: {
    content?: { raw?: string };
    temporal?: { recorded_at?: number };
  };
}

interface MemoryRecallResult {
  items?: MemoryItem[];
}

const RECORD_PREFIX = 'CognitoStorage';
const TOMBSTONE_PREFIX = 'CognitoStorageDeleted';

function recordForKey(key: string): string {
  return `${RECORD_PREFIX} ${encodeURIComponent(key)}`;
}

function tombstoneForKey(key: string): string {
  return `${TOMBSTONE_PREFIX} ${encodeURIComponent(key)}`;
}

/**
 * Loads the optional ESM-only `longmemory` package lazily.
 *
 * The primary path is a native dynamic import. Some CommonJS transforms used by
 * test runners intercept dynamic imports and fall back to `require`, which
 * cannot load an ESM package; in that case use Node's native loader directly.
 */
async function loadLongMemory(): Promise<typeof import('longmemory')> {
  try {
    return await import('longmemory');
  } catch (error) {
    const nodeModule = process.getBuiltinModule?.('module') as
      | {
          _load?: (request: string, parent: unknown, isMain: boolean) => unknown;
          _nodeModulePaths?: (from: string) => string[];
        }
      | undefined;
    if (typeof nodeModule?._load !== 'function' || typeof nodeModule._nodeModulePaths !== 'function') {
      throw error;
    }
    const parent = { paths: nodeModule._nodeModulePaths(process.cwd()) };
    return nodeModule._load('longmemory', parent, false) as typeof import('longmemory');
  }
}

/**
 * Creates a token store backed by LongMemory. This is opt-in: `longmemory` is an
 * optional dependency and is only loaded when this factory is called.
 *
 * Requires Node.js >= 20 and `npm install longmemory` (or an optional
 * dependency entry, as this package uses). For a durable store, pass
 * `{ store: 'sqlite', db_path: './longmemory.db', tenant_id, user_id }`;
 * otherwise the memory exists only for the lifetime of the process.
 */
export async function createLongMemoryStorage(
  options: LongMemoryStorageOptions = {},
): Promise<LongMemoryStorageAdapter> {
  const { createMemory } = await loadLongMemory();
  const memory = Object.keys(options).length > 0 ? await createMemory(options) : await createMemory();
  const userId = options.user_id ?? 'cognito';

  const latestValue = async (key: string): Promise<string | null> => {
    const record = recordForKey(key);
    const tombstone = tombstoneForKey(key);
    const result = (await memory.recall({ text: record, mode: 'strict' })) as unknown as MemoryRecallResult;

    let newest: { recordedAt: number; raw: string } | undefined;
    for (const item of result.items ?? []) {
      const raw = item.node?.content?.raw;
      if (typeof raw !== 'string') continue;
      if (raw !== tombstone && !raw.startsWith(`${record} `)) continue;
      const recordedAt = item.node?.temporal?.recorded_at ?? 0;
      if (!newest || recordedAt >= newest.recordedAt) newest = { recordedAt, raw };
    }

    if (!newest || newest.raw === tombstone) return null;
    return decodeURIComponent(newest.raw.slice(record.length + 1));
  };

  return {
    getItem: latestValue,
    async setItem(key, value) {
      await memory.ingest({ user_id: userId, text: `${recordForKey(key)} ${encodeURIComponent(value)}` });
    },
    async removeItem(key) {
      await memory.ingest({ user_id: userId, text: tombstoneForKey(key) });
    },
    async close() {
      await memory.close();
    },
  };
}
