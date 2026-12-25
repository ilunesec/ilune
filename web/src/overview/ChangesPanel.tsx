import { type Loadable, Panel, Tile, Unloaded } from "@/overview/panels";
import type { EventCounts, WeekEvents } from "@/overview/queries";

const EVENTS: readonly [keyof EventCounts, string][] = [
  ["appeared", "Appeared"],
  ["absent", "Became absent"],
  ["reappeared", "Reappeared"],
  ["changed", "Changed"],
];

/** What happened to identities in the last 7 days, from the change events. */
export function ChangesPanel({ events }: { events: Loadable<WeekEvents> }) {
  const week = events.data;
  return (
    <Panel
      span={5}
      title="Changes in the last 7 days"
      more={{ to: "/reports?view=changes_and_coverage", text: "Changes report" }}
    >
      <Unloaded query={events} what="the changes" />
      {week === undefined ? null : (
        <>
          <div className="tiles t2">
            {EVENTS.map(([event, label]) => (
              <Tile key={event} count={week.counts[event]} label={label} atLeast={!week.complete} />
            ))}
          </div>
          <p className="tnote">
            {week.complete
              ? "Identities only; the report lists every record that changed."
              : "Too many changes to count here, so these are only the latest: the report " +
                "lists them all."}
          </p>
        </>
      )}
    </Panel>
  );
}
