import { describe, expect, it } from "vitest";

import { safeReturnPath } from "@/auth/returnPath";

describe("safeReturnPath", () => {
  it.each(["/", "/identities", "/identities?severity=high#top", "/access/tokens"])(
    "keeps the in-app path %s",
    (path) => {
      expect(safeReturnPath(path)).toBe(path);
    },
  );

  it.each([
    "//evil.example.test/",
    "/\\evil.example.test",
    "https://evil.example.test/",
    "identities",
    "",
    undefined,
    42,
    "/auth/callback?code=x",
    "/signed-out",
  ])("sends %j home", (candidate) => {
    expect(safeReturnPath(candidate)).toBe("/");
  });
});
