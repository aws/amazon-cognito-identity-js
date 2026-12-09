// these tests mimic a real outage by returning 500s in one region
export interface Call {
  region: string;
  operation: string;
  status: number;
}

export interface Outage {
  calls: Call[];
  down(region: string | null): void;
  unreachable(region: string | null): void;
  regionsUsed(): string[];
  reached(region: string): boolean;
  reset(): void;
  restore(): void;
}

export function installOutage(): Outage {
  const realFetch = globalThis.fetch.bind(globalThis);
  let downRegion: string | null = null;
  let unreachableRegion: string | null = null;
  const calls: Call[] = [];

  const regionOf = (url: unknown): string =>
    /cognito-idp\.([^.]+)\./.exec(String(url))?.[1] ?? 'unknown';

  globalThis.fetch = (async (url: string, init?: RequestInit) => {
    const region = regionOf(url);
    const target = (init?.headers as Record<string, string> | undefined)?.['X-Amz-Target'];
    const operation = target?.split('.')[1] ?? 'unknown';

    if (region === unreachableRegion) {
      calls.push({ region, operation, status: 0 });
      throw new TypeError('fetch failed');
    }

    if (region === downRegion) {
      calls.push({ region, operation, status: 503 });
      return new Response(
        JSON.stringify({ __type: 'InternalErrorException', message: 'simulated outage' }),
        { status: 503, headers: { 'content-type': 'application/x-amz-json-1.1' } },
      );
    }

    const response = await realFetch(url, init);
    calls.push({ region, operation, status: response.status });
    return response;
  }) as typeof globalThis.fetch;

  return {
    calls,
    down(region) { downRegion = region; },
    unreachable(region) { unreachableRegion = region; },
    regionsUsed() { return [...new Set(calls.map((call) => call.region))]; },
    reached(region) { return calls.some((call) => call.region === region); },
    reset() { calls.length = 0; downRegion = null; unreachableRegion = null; },
    restore() { globalThis.fetch = realFetch; },
  };
}
