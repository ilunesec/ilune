import { describe, expect, it, vi } from "vitest";

import { ApiError, createApi, unwrap } from "@/api/client";

function recorder(status: number, body: unknown) {
  const requests: Request[] = [];
  const fetcher = (input: Request) => {
    requests.push(input);
    return Promise.resolve(
      new Response(JSON.stringify(body), {
        status,
        headers: {
          "Content-Type": status < 400 ? "application/json" : "application/problem+json",
        },
      }),
    );
  };
  return { requests, fetch: fetcher as typeof fetch };
}

function apiAnswering(status: number, body: unknown) {
  return createApi({
    apiBase: "",
    token: () => Promise.resolve("t"),
    onUnauthorized: vi.fn<() => void>(),
    fetch: recorder(status, body).fetch,
  });
}
describe("createApi", () => {
  it("sends the token as a bearer to the control plane's API", async () => {
    const server = recorder(200, { kind: "user", name: "Grace Okafor", role: "administrator" });
    const api = createApi({
      apiBase: "http://127.0.0.1:8080",
      token: () => Promise.resolve("id-token"),
      onUnauthorized: vi.fn<() => void>(),
      fetch: server.fetch,
    });
    const me = unwrap(await api.GET("/me"));
    expect(me.role).toBe("administrator");
    expect(server.requests[0]?.url).toBe("http://127.0.0.1:8080/api/v1/me");
    expect(server.requests[0]?.headers.get("Authorization")).toBe("Bearer id-token");
  });

  it("sends no Authorization header when signed out", async () => {
    const server = recorder(200, { kind: "user", name: "x" });
    const api = createApi({
      apiBase: "",
      token: () => Promise.resolve(undefined),
      onUnauthorized: vi.fn<() => void>(),
      fetch: server.fetch,
    });
    await api.GET("/me");
    expect(server.requests[0]?.headers.has("Authorization")).toBe(false);
  });

  it("reports a refused token", async () => {
    const onUnauthorized = vi.fn<() => void>();
    const api = createApi({
      apiBase: "",
      token: () => Promise.resolve("expired"),
      onUnauthorized,
      fetch: recorder(401, { title: "Unauthorized", status: 401 }).fetch,
    });
    await api.GET("/me");
    expect(onUnauthorized).toHaveBeenCalledOnce();
  });
});

describe("unwrap", () => {
  it("throws the control plane's problem detail", async () => {
    const api = apiAnswering(403, { title: "Forbidden", status: 403, detail: "already claimed" });
    const result = await api.POST("/bootstrap/claim", { body: { token: "x" } });
    let caught: unknown;
    try {
      unwrap(result);
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(ApiError);
    expect(caught).toMatchObject({ status: 403, message: "already claimed" });
  });

  it("falls back to the status when the body is not a problem", async () => {
    const result = await apiAnswering(502, null).GET("/me");
    expect(() => unwrap(result)).toThrow("The control plane answered 502.");
  });
});
