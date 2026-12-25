import { describe, expect, it } from "vitest";

import { ConfigError, loadConfig, parseConfig } from "@/config";

const valid = { apiBase: "", oidc: { issuer: "https://idp.example.test", clientId: "ilune-web" } };

function answer(body: string, status = 200): typeof fetch {
  return () => Promise.resolve(new Response(body, { status, statusText: "Error" }));
}

const offline: typeof fetch = () => Promise.reject(new TypeError("Failed to fetch"));

describe("parseConfig", () => {
  it("accepts the control plane's settings", () => {
    expect(parseConfig(valid)).toEqual(valid);
  });

  it("drops a trailing slash from the API address", () => {
    expect(parseConfig({ ...valid, apiBase: "http://127.0.0.1:8080/" }).apiBase).toBe(
      "http://127.0.0.1:8080",
    );
  });

  it.each([
    [null, "not a JSON object"],
    [{ oidc: valid.oidc }, "no apiBase"],
    [{ apiBase: "" }, "no oidc.issuer"],
    [{ apiBase: "", oidc: { issuer: "https://idp.example.test" } }, "no oidc.clientId"],
    [{ apiBase: "", oidc: { issuer: "", clientId: "ilune-web" } }, "names no sign-in provider"],
  ])("refuses %j", (raw, message) => {
    expect(() => parseConfig(raw)).toThrow(message);
  });
});

describe("loadConfig", () => {
  it("reads /config.json", async () => {
    await expect(loadConfig(answer(JSON.stringify(valid)))).resolves.toEqual(valid);
  });

  it("names the status when the control plane refuses", async () => {
    await expect(loadConfig(answer("", 404))).rejects.toThrow("answered 404");
  });

  it("explains a body that is not JSON", async () => {
    await expect(loadConfig(answer("<!doctype html>"))).rejects.toThrow("not valid JSON");
  });

  it("explains an unreachable control plane", async () => {
    await expect(loadConfig(offline)).rejects.toBeInstanceOf(ConfigError);
  });
});
