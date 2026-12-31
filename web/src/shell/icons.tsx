import type { SVGProps } from "react";

type IconProps = SVGProps<SVGSVGElement>;

/**
 * The brand symbol: three gold rays aimed at one focus, each 19 units wide. Its geometry is
 * fixed, so do not redraw it. This one is cropped to the rays, for the header, where it sits
 * beside the word.
 */
export function IluneSymbol(props: IconProps) {
  return (
    <svg viewBox="30.5 30.5 119 119" aria-hidden="true" {...props}>
      <g fill="none" stroke="var(--brand-gold)" strokeWidth="19" strokeLinecap="round">
        <path d="M140 40V102" />
        <path d="M69.29 69.29L113.13 113.13" />
        <path d="M40 140H102" />
      </g>
    </svg>
  );
}

export function ThemeIcon(props: IconProps) {
  return (
    <svg viewBox="0 0 16 16" aria-hidden="true" {...props}>
      <circle cx="8" cy="8" r="5.5" fill="none" stroke="currentColor" strokeWidth="1.5" />
      <path d="M8 2.5a5.5 5.5 0 0 1 0 11Z" fill="currentColor" />
    </svg>
  );
}

export function PersonIcon(props: IconProps) {
  return (
    <svg viewBox="0 0 16 16" aria-hidden="true" {...props}>
      <circle cx="8" cy="5.5" r="2.75" fill="none" stroke="currentColor" strokeWidth="1.5" />
      <path
        d="M2.75 14c.5-2.9 2.6-4.5 5.25-4.5s4.75 1.6 5.25 4.5"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
      />
    </svg>
  );
}

export function ChevronIcon(props: IconProps) {
  return (
    <svg viewBox="0 0 16 16" aria-hidden="true" {...props}>
      <path
        d="m4 6 4 4 4-4"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

/** Severity marks: red triangle high, orange diamond medium, slate circle low, a dash for none. */
export function SeverityMark({
  severity,
  ...props
}: IconProps & { severity: "high" | "medium" | "low" | "none" }) {
  const shapes = {
    high: <path d="M6 1 11.2 10.5H.8Z" fill="currentColor" />,
    medium: <path d="M6 .8 11.2 6 6 11.2.8 6Z" fill="currentColor" />,
    low: <circle cx="6" cy="6" r="4.2" fill="none" stroke="currentColor" strokeWidth="1.6" />,
    none: <path d="M2 6h8" stroke="currentColor" strokeWidth="1.6" />,
  };
  return (
    <svg viewBox="0 0 12 12" width="12" height="12" aria-hidden="true" {...props}>
      {shapes[severity]}
    </svg>
  );
}

export function CheckIcon(props: IconProps) {
  return (
    <svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true" {...props}>
      <path d="M2.5 8.5 6.5 12.5 13.5 4" fill="none" stroke="currentColor" strokeWidth="2" />
    </svg>
  );
}

export function SearchIcon(props: IconProps) {
  return (
    <svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true" {...props}>
      <circle cx="7" cy="7" r="4.5" fill="none" stroke="currentColor" strokeWidth="1.5" />
      <path d="m10.4 10.4 3.6 3.6" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
    </svg>
  );
}

function Stroke({ outline, ...props }: IconProps & { outline: string }) {
  return (
    <svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true" {...props}>
      <path
        d={outline}
        fill="none"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function KeyIcon(props: IconProps) {
  return <Stroke outline="M8 8h6.5M12 8v2.5M14 8v2M2 8a3 3 0 1 0 6 0 3 3 0 1 0-6 0" {...props} />;
}

export function GrantIcon(props: IconProps) {
  return (
    <Stroke outline="M8 1.8 13.5 4v4c0 3.2-2.3 5.4-5.5 6.2C4.8 13.4 2.5 11.2 2.5 8V4Z" {...props} />
  );
}

export function TrustIcon(props: IconProps) {
  return (
    <Stroke
      outline="M6.5 9.5 9.5 6.5M7 4.5l1.3-1.3a2.8 2.8 0 0 1 4 4L11 8.5M9 11.5l-1.3 1.3a2.8 2.8 0 0 1-4-4L5 7.5"
      {...props}
    />
  );
}

export function ClockIcon(props: IconProps) {
  return (
    <Stroke outline="M8 4.8V8l2.2 1.6M2.2 8a5.8 5.8 0 1 0 11.6 0 5.8 5.8 0 1 0-11.6 0" {...props} />
  );
}

export function StoreIcon(props: IconProps) {
  return (
    <Stroke
      outline="M3.5 2.5h9a1.5 1.5 0 0 1 1.5 1.5v8a1.5 1.5 0 0 1-1.5 1.5h-9A1.5 1.5 0 0 1 2 12V4a1.5 1.5 0 0 1 1.5-1.5ZM5.6 8a2.4 2.4 0 1 0 4.8 0 2.4 2.4 0 1 0-4.8 0"
      {...props}
    />
  );
}
