import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

describe("RedTeam Harness API client", () => {
  beforeEach(() => {
    vi.resetModules();
    vi.stubGlobal("window", { location: { protocol: "http:", hostname: "127.0.0.1" } });
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
  });

  it("defaults to port 8013 on the current host", async () => {
    const mod = await import("./redteam");
    expect(mod.REDTEAM_BASE).toBe("http://127.0.0.1:8013");
  });

  it("honours VITE_REDTEAM_BASE and strips trailing slashes", async () => {
    vi.stubEnv("VITE_REDTEAM_BASE", "https://redteam.example.test/api/");
    const mod = await import("./redteam");
    expect(mod.REDTEAM_BASE).toBe("https://redteam.example.test/api");
  });

  it("sends JSON POST requests and parses the response", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );
    vi.stubGlobal("fetch", fetchMock);
    const mod = await import("./redteam");

    const result = await mod.rtPost("/api/runs", { targetIds: ["lab"] });

    expect(result).toEqual({ ok: true });
    expect(fetchMock).toHaveBeenCalledWith(
      "http://127.0.0.1:8013/api/runs",
      expect.objectContaining({
        method: "POST",
        body: JSON.stringify({ targetIds: ["lab"] }),
        cache: "no-store",
      }),
    );
  });

  it("uses PATCH for finding triage and DELETE for target removal", async () => {
    const fetchMock = vi.fn().mockImplementation(
      async () =>
        new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
    );
    vi.stubGlobal("fetch", fetchMock);
    const mod = await import("./redteam");

    await mod.rtPatch("/api/findings/RT-1", { status: "confirmed", note: "validated" });
    await mod.rtDel("/api/config/targets/lab");

    expect(fetchMock).toHaveBeenNthCalledWith(
      1,
      "http://127.0.0.1:8013/api/findings/RT-1",
      expect.objectContaining({ method: "PATCH", body: JSON.stringify({ status: "confirmed", note: "validated" }) }),
    );
    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      "http://127.0.0.1:8013/api/config/targets/lab",
      expect.objectContaining({ method: "DELETE" }),
    );
  });

  it("surfaces API error details (string detail)", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ detail: "target not found" }), {
          status: 404,
          headers: { "Content-Type": "application/json" },
        }),
      ),
    );
    const mod = await import("./redteam");

    await expect(mod.rt("/api/targets/missing")).rejects.toMatchObject({
      status: 404,
      message: "target not found",
    });
  });

  it("formats FastAPI validation detail arrays", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(
          JSON.stringify({ detail: [{ loc: ["body", "targetIds"], msg: "Field required" }] }),
          { status: 422, headers: { "Content-Type": "application/json" } },
        ),
      ),
    );
    const mod = await import("./redteam");

    await expect(mod.rtPost("/api/runs", {})).rejects.toMatchObject({
      status: 422,
      message: "body.targetIds: Field required",
    });
  });

  it("reports an unreachable backend with the configured base URL", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("failed to fetch")));
    const mod = await import("./redteam");

    await expect(mod.rt("/api/status")).rejects.toMatchObject({
      status: 0,
    });
    const mod2 = await import("./redteam");
    await expect(mod2.rt("/api/status")).rejects.toThrow("http://127.0.0.1:8013");
  });
});
