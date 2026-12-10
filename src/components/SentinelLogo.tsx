import React from 'react';

interface SentinelLogoProps {
  variant?: 'icon' | 'horizontal' | 'compact';
  tone?: 'light' | 'dark' | 'blue';
  size?: number;
  className?: string;
}

export const SentinelLogo: React.FC<SentinelLogoProps> = ({
  variant = 'horizontal',
  tone = 'light',
  size = 32,
  className = '',
}) => {
  const isLight = tone === 'light';
  const isBlueBg = tone === 'blue';
  const shieldFill = isLight || isBlueBg ? '#FFFFFF' : '#111C2E';
  const shieldStroke = isBlueBg ? '#DBEAFE' : '#2563EB';
  const meshStroke = isLight || isBlueBg ? '#93C5FD' : '#60A5FA';
  const sideNodeFill = isLight || isBlueBg ? '#1E40AF' : '#93C5FD';
  const wordColor = isLight ? '#172033' : '#FFFFFF';
  const subColor = isLight ? '#64748B' : isBlueBg ? '#DBEAFE' : '#94A3B8';

  const iconSvg = (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
      className="shrink-0"
    >
      <path
        d="M32 6L54 15.5V31.5C54 45.2 44.2 54.8 32 58.5C19.8 54.8 10 45.2 10 31.5V15.5L32 6Z"
        fill={shieldFill}
        stroke={shieldStroke}
        strokeWidth="2.8"
        strokeLinejoin="round"
      />
      <path
        d="M21 24.5L32 18.5L43 24.5M21 24.5L23.5 37L32 44.5L40.5 37L43 24.5"
        stroke={meshStroke}
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <circle cx="32" cy="18.5" r="2.8" fill="#2563EB" />
      <circle cx="21" cy="24.5" r="2.4" fill={sideNodeFill} />
      <circle cx="43" cy="24.5" r="2.4" fill={sideNodeFill} />
      <path
        d="M25.5 32.5L30.2 37.2L39.5 27.5"
        stroke="#16A34A"
        strokeWidth="3.2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );

  if (variant === 'icon') {
    return <span className={`inline-flex items-center ${className}`}>{iconSvg}</span>;
  }

  if (variant === 'compact') {
    return (
      <span className={`inline-flex items-center gap-2.5 whitespace-nowrap ${className}`}>
        {iconSvg}
        <span className="font-bold tracking-tight text-sm" style={{ color: wordColor }}>
          SentinelLab
        </span>
      </span>
    );
  }

  return (
    <span className={`inline-flex items-center gap-2.5 whitespace-nowrap ${className}`}>
      {iconSvg}
      <span className="flex flex-col leading-none">
        <span className="font-bold tracking-tight text-[15px]" style={{ color: wordColor }}>
          SentinelLab
        </span>
        <span className="text-[11px] font-medium mt-1" style={{ color: subColor }}>
          Secure Every AI Agent.
        </span>
      </span>
    </span>
  );
};
