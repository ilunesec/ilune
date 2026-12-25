import { formatDateTime } from "@/sources/parts";
import { type Source, useSetSchedule } from "@/sources/queries";
import { scheduleLabel } from "@/sources/vocabulary";

/** The intervals offered, in hours. A source with another interval keeps it as an extra choice. */
const INTERVALS = [1, 6, 12, 24, 168];

type Schedule = NonNullable<Source["schedule"]>;

/** A source without a schedule shows as off, as on the Sources tab. */
const OFF: Schedule = { enabled: false, interval_hours: 24 };

function scannerNames(names: string[]): string {
  return names.length === 0 ? "the scanners configured with this source" : names.join(" or ");
}

function nextLine(schedule: Schedule, scanners: string[]): string {
  if (!schedule.enabled) return "No scheduled scans. Scans run only when someone requests one.";
  const next = schedule.next_scan_at;
  if (next === undefined) {
    return (
      "Ilune is not scheduling it now: the source is disabled, past its end date, or on no " +
      "scanner's list."
    );
  }
  const when =
    new Date(next).getTime() <= Date.now() ? "at the scheduler's next check" : formatDateTime(next);
  const who = scannerNames(scanners);
  return `Next request: ${when}. Ilune sends it to ${who} at its next check-in.`;
}

function ScheduleForm({ source, schedule }: { source: Source; schedule: Schedule }) {
  const setSchedule = useSetSchedule(source.id);
  const save = (enabled: boolean, intervalHours: number) =>
    setSchedule.mutate({ id: source.id, enabled, intervalHours });
  const options = INTERVALS.includes(schedule.interval_hours)
    ? INTERVALS
    : [...INTERVALS, schedule.interval_hours].toSorted((a, b) => a - b);
  return (
    <>
      <div className="inline">
        <label className="inline">
          <input
            type="checkbox"
            checked={schedule.enabled}
            disabled={setSchedule.isPending}
            onChange={(event) => save(event.currentTarget.checked, schedule.interval_hours)}
          />{" "}
          Request a scan
        </label>
        <select
          className="schedule-every"
          aria-label="How often"
          value={schedule.interval_hours}
          disabled={!schedule.enabled || setSchedule.isPending}
          onChange={(event) => save(true, Number(event.currentTarget.value))}
        >
          {options.map((hours) => (
            <option key={hours} value={hours}>
              {scheduleLabel(hours).toLowerCase()}
            </option>
          ))}
        </select>
      </div>
      {setSchedule.isError ? (
        <p className="form-error" role="alert">
          Not saved: {setSchedule.error.message}
        </p>
      ) : null}
    </>
  );
}

export function ScheduleBlock(props: { source: Source; scanners: string[]; editable: boolean }) {
  const schedule = props.source.schedule ?? OFF;
  return (
    <section className="block">
      <h2>Schedule</h2>
      {props.editable ? (
        <ScheduleForm source={props.source} schedule={schedule} />
      ) : (
        <p>{schedule.enabled ? scheduleLabel(schedule.interval_hours) : "Off"}</p>
      )}
      <p className="muted">{nextLine(schedule, props.scanners)}</p>
    </section>
  );
}
