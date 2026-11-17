import { useEffect, useState } from 'react';

import { api } from '../lib/api';
import { strengthColor, strengthLabel, strengthText } from '../lib/format';
import { useDebounced } from '../lib/hooks';
import type { StrengthDto } from '../lib/types';

/**
 * Live strength feedback. The estimate (zxcvbn) runs in the Rust core, which
 * models dictionary words, keyboard patterns, dates and substitutions – not
 * just character classes – and explains *why* a password is weak.
 */
export function StrengthMeter({ password, context = [], showDetails = true }: { password: string; context?: string[]; showDetails?: boolean }) {
  const debounced = useDebounced(password, 250);
  const [result, setResult] = useState<{ input: string; strength: StrengthDto } | null>(null);
  const contextKey = context.join('\u0000');

  useEffect(() => {
    if (!debounced) return undefined;
    let cancelled = false;
    api
      .checkStrength(debounced, contextKey ? contextKey.split('\u0000') : [])
      .then((s) => {
        if (!cancelled) setResult({ input: debounced, strength: s });
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [debounced, contextKey]);

  const strength = password && result && result.input === debounced ? result.strength : null;
  const score = strength?.score ?? null;
  return (
    <div className="mt-2" aria-live="polite">
      <div className="flex gap-1" aria-hidden="true">
        {[0, 1, 2, 3, 4].map((i) => (
          <div key={i} className={`h-1.5 flex-1 rounded-full ${score !== null && i <= score ? strengthColor(score) : 'bg-neutral-800'}`} />
        ))}
      </div>
      {password && strength ? (
        <div className="mt-1.5 text-xs">
          <span className={`font-semibold ${strengthText(score)}`}>{strengthLabel(score)}</span>
          <span className="text-neutral-500"> · would take {strength.crackTime} to crack offline</span>
          {showDetails && strength.warning ? <p className="mt-1 text-amber-300">{strength.warning}</p> : null}
          {showDetails && strength.suggestions.length > 0 && (score ?? 0) < 3 ? (
            <ul className="mt-1 list-inside list-disc text-neutral-400">
              {strength.suggestions.slice(0, 2).map((s) => (
                <li key={s}>{s}</li>
              ))}
            </ul>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
