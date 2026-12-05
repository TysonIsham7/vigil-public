export interface Limiter {
  take(key: string, now: number): boolean;
}

interface Stamp {
  at: number;
}

/** Per-instance sliding window. Isolates do not share counters. */
export function createLimiter(perClient: number, perInstance: number, windowMs: number): Limiter {
  const clients = new Map<string, Stamp[]>();
  const instance: Stamp[] = [];

  function prune(stamps: Stamp[], now: number): void {
    const cutoff = now - windowMs;
    while (stamps.length > 0 && (stamps[0]?.at ?? 0) <= cutoff) stamps.shift();
  }

  return {
    take(key: string, now: number): boolean {
      prune(instance, now);
      if (instance.length >= perInstance) return false;
      const stamps = clients.get(key) ?? [];
      prune(stamps, now);
      if (stamps.length >= perClient) {
        if (stamps.length === 0) clients.delete(key);
        else clients.set(key, stamps);
        return false;
      }
      const stamp = { at: now };
      stamps.push(stamp);
      instance.push(stamp);
      clients.set(key, stamps);
      if (clients.size > 200) {
        const oldest = clients.keys().next().value;
        if (oldest !== undefined) clients.delete(oldest);
      }
      return true;
    },
  };
}

export const CLIENT_LIMIT = 10;
export const INSTANCE_LIMIT = 30;
export const LIMIT_WINDOW_MS = 60_000;

export const limiter = createLimiter(CLIENT_LIMIT, INSTANCE_LIMIT, LIMIT_WINDOW_MS);
