import { useEffect, useState } from 'react';
import type { ReactNode } from 'react';

import { AlertIcon, ShieldIcon } from '../components/icons';
import { Banner, Spinner } from '../components/ui';
import { api, errorMessage } from '../lib/api';
import { eventLabel, formatDateTime, isWarningEvent } from '../lib/format';
import type { EventDto, ReportItem, SecurityReport } from '../lib/types';

function Section({ title, count, tone, description, children }: { title: string; count: number; tone: 'red' | 'amber' | 'neutral'; description: string; children?: ReactNode }) {
  const color = count === 0 ? 'text-emerald-300' : tone === 'red' ? 'text-red-300' : tone === 'amber' ? 'text-amber-300' : 'text-neutral-300';
  return (
    <div className="card p-5">
      <div className="flex items-center justify-between">
        <p className="font-semibold">{title}</p>
        <span className={`text-2xl font-bold ${color}`}>{count}</span>
      </div>
      <p className="mt-1 text-xs text-neutral-400">{description}</p>
      {count > 0 && children ? <div className="mt-3">{children}</div> : null}
    </div>
  );
}

function ItemList({ items, onOpen }: { items: ReportItem[]; onOpen: (id: string) => void }) {
  return (
    <ul className="space-y-1">
      {items.slice(0, 8).map((i) => (
        <li key={i.id}>
          <button type="button" className="flex w-full justify-between rounded-md px-2 py-1.5 text-left text-sm hover:bg-neutral-800" onClick={() => onOpen(i.id)}>
            <span className="truncate">{i.title}</span>
            <span className="truncate pl-3 text-xs text-neutral-500">{i.username}</span>
          </button>
        </li>
      ))}
      {items.length > 8 ? <li className="px-2 text-xs text-neutral-500">and {items.length - 8} more…</li> : null}
    </ul>
  );
}

export function SecurityView({ onOpen }: { onOpen: (id: string) => void }) {
  const [report, setReport] = useState<SecurityReport | null>(null);
  const [events, setEvents] = useState<EventDto[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    Promise.all([api.securityReport(), api.securityEvents()])
      .then(([r, e]) => {
        setReport(r);
        setEvents(e);
      })
      .catch((e: unknown) => setError(errorMessage(e)));
  }, []);

  if (error) return <div className="p-8"><Banner kind="error">{error}</Banner></div>;
  if (!report) return <div className="flex h-full items-center justify-center"><Spinner /></div>;

  const ringColor = report.score >= 80 ? '#34d399' : report.score >= 50 ? '#fbbf24' : '#f87171';
  const reusedCount = report.reusedGroups.reduce((n, g) => n + g.length, 0);

  return (
    <div className="mx-auto max-w-5xl p-8">
      <h1 className="text-2xl font-bold">Security</h1>
      <p className="mt-1 text-sm text-neutral-400">Analysed locally – no password ever leaves this computer.</p>

      <div className="card mt-6 flex items-center gap-8 p-6">
        <div className="relative h-28 w-28 shrink-0">
          <svg viewBox="0 0 36 36" className="h-28 w-28 -rotate-90">
            <circle cx="18" cy="18" r="15.9" fill="none" stroke="#262626" strokeWidth="3" />
            <circle cx="18" cy="18" r="15.9" fill="none" stroke={ringColor} strokeWidth="3" strokeLinecap="round" strokeDasharray={`${report.score} 100`} />
          </svg>
          <div className="absolute inset-0 flex flex-col items-center justify-center">
            <span className="text-3xl font-bold">{report.score}</span>
            <span className="text-[10px] uppercase tracking-wide text-neutral-500">score</span>
          </div>
        </div>
        <div>
          <p className="text-lg font-semibold">
            {report.total === 0 ? 'No logins yet' : report.score >= 80 ? 'Your vault is in good shape' : report.score >= 50 ? 'Some logins need attention' : 'Several logins are at risk'}
          </p>
          <p className="mt-1 text-sm text-neutral-400">
            {report.total} login{report.total === 1 ? '' : 's'} analysed. Fix weak and reused passwords first: they are what attackers exploit after a breach.
          </p>
        </div>
      </div>

      <div className="mt-5 grid grid-cols-2 gap-5">
        <Section title="Weak passwords" count={report.weak.length} tone="red" description="Easy to guess with dictionary and pattern attacks.">
          <ItemList items={report.weak} onOpen={onOpen} />
        </Section>
        <Section title="Reused passwords" count={reusedCount} tone="amber" description="One breach exposes every site that shares the password.">
          <div className="space-y-3">
            {report.reusedGroups.slice(0, 4).map((g, i) => (
              <div key={g.map((x) => x.id).join()} className="rounded-lg bg-neutral-950/60 p-2">
                <p className="px-2 pb-1 text-xs text-neutral-500">Group {i + 1} · {g.length} logins share one password</p>
                <ItemList items={g} onOpen={onOpen} />
              </div>
            ))}
          </div>
        </Section>
        <Section title="Old passwords" count={report.old.length} tone="neutral" description="Unchanged for more than a year.">
          <ItemList items={report.old} onOpen={onOpen} />
        </Section>
        <Section title="Missing passwords" count={report.emptyPasswords.length} tone="neutral" description="Entries without a saved password.">
          <ItemList items={report.emptyPasswords} onOpen={onOpen} />
        </Section>
      </div>
      <p className="mt-3 text-xs text-neutral-500">
        {report.withoutTotp} of {report.total} logins have no two-factor (TOTP) key saved. Enable 2FA on important accounts where the website offers it.
      </p>

      <h2 className="mt-10 flex items-center gap-2 text-lg font-semibold">
        <ShieldIcon className="h-5 w-5 text-accent-300" /> Activity log
      </h2>
      <p className="mt-1 text-xs text-neutral-500">Stored inside the encrypted vault. Contains no passwords.</p>
      <ul className="card mt-3 divide-y divide-neutral-800">
        {events.length === 0 ? <li className="p-4 text-sm text-neutral-500">No events yet.</li> : null}
        {events.slice(0, 50).map((e, i) => (
          <li key={`${e.at}-${i}`} className="flex items-center gap-3 px-4 py-2.5 text-sm">
            {isWarningEvent(e.kind) ? <AlertIcon className="h-4 w-4 shrink-0 text-amber-300" /> : <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-neutral-600" />}
            <span className={isWarningEvent(e.kind) ? 'text-amber-200' : ''}>{eventLabel(e.kind)}</span>
            {e.detail ? <span className="truncate text-neutral-500">· {e.detail}</span> : null}
            <span className="ml-auto shrink-0 text-xs text-neutral-500">{formatDateTime(e.at)}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}
