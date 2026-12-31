export const DAY_MS = 86_400_000;

const dateFormat = new Intl.DateTimeFormat("en-GB", {
  day: "numeric",
  month: "short",
  year: "numeric",
  timeZone: "UTC",
});

/** A date as "3 Nov 2026". */
export function formatDate(value: string | Date): string {
  return dateFormat.format(typeof value === "string" ? new Date(value) : value);
}

/**
 * Whole days from now until a time, rounded down. It is negative as soon as the time has passed,
 * so something that expired an hour ago counts as expired. 0 means within the next 24 hours.
 */
export function daysUntil(value: string, now: Date = new Date()): number {
  return Math.floor((new Date(value).getTime() - now.getTime()) / DAY_MS);
}

/** Days since 1 January 1970, UTC. */
function utcDay(at: Date): number {
  return Math.floor(at.getTime() / DAY_MS);
}

/** Compares UTC dates, not hours, so late yesterday reads as Yesterday and not as Today. */
export function daysAgo(value: string, now: Date = new Date()): string {
  const days = utcDay(now) - utcDay(new Date(value));
  if (days <= 0) return "Today";
  if (days === 1) return "Yesterday";
  return `${days} days ago`;
}

export function plural(count: number, one: string, many = `${one}s`): string {
  return `${count.toLocaleString("en-GB")} ${count === 1 ? one : many}`;
}

/**
 * A count that may miss records from areas that were not read. It is never shown as zero then.
 * `text` is how the count reads when it is complete, such as "2 credentials".
 */
export function counted(
  count: number,
  complete: boolean,
  text = count.toLocaleString("en-GB"),
): string {
  if (complete) return text;
  return count === 0 ? "Unknown" : `At least ${text}`;
}

/** For a time that is still ahead. 0 days can end tomorrow, so it does not read as today. */
export function inDays(days: number): string {
  return days === 0 ? "in less than a day" : `in ${plural(days, "day")}`;
}

export function capitalise(text: string): string {
  return text.charAt(0).toUpperCase() + text.slice(1);
}

/** A record that another record points to. Its source may give it no name. */
export interface Ref {
  key: string;
  display_name?: string | undefined;
}

export function nameOf(ref: Ref): string {
  return ref.display_name ?? ref.key;
}
