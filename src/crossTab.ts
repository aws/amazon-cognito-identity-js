import type { CrossTabSyncAdapter, TokenEvent } from './types';

/** Syncs sign-in, sign-out and token refresh across tabs over a `BroadcastChannel` named `CognitoAuth.<clientId>`. */
export class CrossTabSync implements CrossTabSyncAdapter {
  private channel: BroadcastChannel | null = null;
  private listener: ((event: TokenEvent) => void) | null = null;

  constructor(private readonly clientId: string) {}

  start(onEvent: (event: TokenEvent) => void): void {
    if (typeof BroadcastChannel === 'undefined') return;
    this.stop();
    this.channel = new BroadcastChannel(`CognitoAuth.${this.clientId}`);
    (this.channel as { unref?: () => void }).unref?.();
    this.listener = onEvent;
    this.channel.onmessage = (e: MessageEvent<TokenEvent>) => {
      this.listener?.(e.data);
    };
  }

  broadcast(event: TokenEvent): void {
    this.channel?.postMessage(event);
  }

  stop(): void {
    this.channel?.close();
    this.channel = null;
    this.listener = null;
  }
}

export function defaultCrossTabSync(clientId: string): CrossTabSyncAdapter | undefined {
  if (typeof window === 'undefined') return undefined;
  if (typeof BroadcastChannel === 'undefined') return undefined;
  return new CrossTabSync(clientId);
}
