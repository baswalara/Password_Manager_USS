import { useEffect, useRef, useState } from 'react';

import { api } from './api';

/** Debounced copy of a value. */
export function useDebounced<T>(value: T, delayMs: number): T {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const t = window.setTimeout(() => setDebounced(value), delayMs);
    return () => window.clearTimeout(t);
  }, [value, delayMs]);
  return debounced;
}

/** Seconds remaining until `deadline` (ms epoch), ticking every 250 ms and
 *  stopping by itself once the deadline has passed. */
export function useCountdown(deadline: number | null): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (deadline === null) return undefined;
    const t = window.setInterval(() => {
      const current = Date.now();
      setNow(current);
      if (current >= deadline) window.clearInterval(t);
    }, 250);
    return () => window.clearInterval(t);
  }, [deadline]);
  if (deadline === null) return 0;
  return Math.max(0, Math.ceil((deadline - now) / 1000));
}

/**
 * Reports user activity (keyboard, pointer, wheel) to the Rust core so its
 * idle auto-lock timer is reset. Throttled to one IPC call per 5 seconds.
 * Returns the time of the last local activity for the countdown display.
 */
export function useActivityHeartbeat(enabled: boolean): number {
  const [lastActivity, setLastActivity] = useState(() => Date.now());
  const lastSent = useRef(0);
  useEffect(() => {
    if (!enabled) return undefined;
    const onActivity = () => {
      const now = Date.now();
      setLastActivity(now);
      if (now - lastSent.current > 5000) {
        lastSent.current = now;
        api.touch().catch(() => undefined);
      }
    };
    const opts: AddEventListenerOptions = { passive: true, capture: true };
    const kinds = ['keydown', 'pointerdown', 'wheel', 'pointermove'] as const;
    kinds.forEach((k) => window.addEventListener(k, onActivity, opts));
    return () => kinds.forEach((k) => window.removeEventListener(k, onActivity, opts));
  }, [enabled]);
  return lastActivity;
}

/** Clears a revealed secret from component state after `ms` milliseconds. */
export function useAutoHide<T>(value: T | null, clear: () => void, ms: number): void {
  useEffect(() => {
    if (value === null) return undefined;
    const t = window.setTimeout(clear, ms);
    return () => window.clearTimeout(t);
  }, [value, clear, ms]);
}
