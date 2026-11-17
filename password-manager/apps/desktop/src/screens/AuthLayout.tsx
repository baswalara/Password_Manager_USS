import type { ReactNode } from 'react';

import { Logo } from '../components/Logo';

export function AuthLayout({ title, subtitle, children, footer }: { title: string; subtitle?: ReactNode; children: ReactNode; footer?: ReactNode }) {
  return (
    <div className="flex h-full items-center justify-center overflow-y-auto bg-[radial-gradient(ellipse_at_top,rgba(99,102,241,0.18),transparent_60%)] p-6">
      <div className="w-full max-w-md animate-fade-in">
        <div className="mb-8 flex flex-col items-center text-center">
          <Logo size={56} />
          <h1 className="mt-5 text-2xl font-bold tracking-tight">{title}</h1>
          {subtitle ? <div className="mt-2 text-sm text-neutral-400">{subtitle}</div> : null}
        </div>
        <div className="card bg-neutral-900/80 p-7 shadow-2xl">{children}</div>
        {footer ? <div className="mt-5 text-center text-sm text-neutral-400">{footer}</div> : null}
      </div>
    </div>
  );
}
