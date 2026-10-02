export function Logo({ size = 40 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" aria-hidden="true">
      <defs>
        <linearGradient id="aegis-g" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#6366f1" />
          <stop offset="1" stopColor="#3730a3" />
        </linearGradient>
      </defs>
      <rect x="2" y="2" width="60" height="60" rx="16" fill="url(#aegis-g)" />
      <path d="M32 12 16 18v12c0 10 6.8 16.6 16 18.4C41.2 46.6 48 40 48 30V18Z" fill="#fff" />
      <rect x="25" y="29" width="14" height="11" rx="2" fill="#4338ca" />
      <path d="M27.5 29v-3a4.5 4.5 0 0 1 9 0v3" fill="none" stroke="#4338ca" strokeWidth="2.6" />
    </svg>
  );
}
