import { describe, expect, it } from "vitest";

import { heldAreas, heldGap, joinGaps, runGap, unreadGrantAreas } from "@/sources/coverage";

const AT = "2026-11-14T06:00:00Z";

describe("runGap", () => {
  it("says a source with no run is not scanned yet", () => {
    expect(runGap(undefined)).toBe("not scanned yet");
  });

  it.each(["complete", "complete_with_warnings", "partial"])(
    "leaves a finished %s run to the areas",
    (state) => {
      expect(runGap({ state, finished_at: AT })).toBeUndefined();
    },
  );

  it("names a failed or unfinished run by its state", () => {
    expect(runGap({ state: "failed", finished_at: AT })).toBe("latest scan failed");
    expect(runGap({ state: "running" })).toBe("latest scan in progress");
  });

  it("never takes a run with no finish time as finished, whatever its state", () => {
    expect(runGap({ state: "complete" })).toBeDefined();
  });

  it("names a state it does not know by its own word", () => {
    expect(runGap({ state: "paused", finished_at: AT })).toBe("latest scan paused");
  });
});

describe("heldGap", () => {
  it("says nothing when no removal was held", () => {
    expect(heldGap("entra", [])).toBeUndefined();
  });

  it("names each held area once, by its area kind", () => {
    expect(heldAreas(["applications/tenant-1", "applications/tenant-2", "groups"])).toEqual([
      "applications",
      "groups",
    ]);
    expect(heldGap("entra", ["applications/tenant-1", "applications/tenant-2"])).toBe(
      "Applications: removals held by the deletion threshold",
    );
  });
});

describe("joinGaps", () => {
  it("joins the reasons given and drops the rest", () => {
    expect(joinGaps(["not scanned yet", undefined, "groups: held"])).toBe(
      "not scanned yet; groups: held",
    );
  });

  it("says there is no gap when no reason was given", () => {
    expect(joinGaps([undefined, undefined])).toBeUndefined();
  });
});

const unit = (id: string, produces: ("identity" | "credential" | "relationship")[]) => ({
  id,
  instance: "tenant",
  required: false,
  permissions: [],
  produces,
});

describe("unreadGrantAreas", () => {
  const entra = {
    id: "entra",
    display_name: "Microsoft Entra ID",
    version: "1",
    settings: [],
    units: [
      unit("applications", ["identity", "credential", "relationship"]),
      unit("agent_users", ["identity", "relationship"]),
      unit("app_permissions", ["relationship"]),
      unit("directory_roles", ["relationship"]),
    ],
  };
  const health = {
    id: "s",
    name: "s",
    integration: "entra",
    units_not_complete: [],
    held_units: [],
    expired_credentials: 0,
    expiring_credentials: 0,
    areas: [{ area: "directory_roles", read: true, reasons: [] }],
  };

  it("names only the unread areas that read grants alone, not those that also read identities", () => {
    expect(unreadGrantAreas(health, entra)).toEqual(["app_permissions"]);
  });

  it("cannot say without the integration's areas", () => {
    expect(unreadGrantAreas(health, undefined)).toBeUndefined();
  });
});
