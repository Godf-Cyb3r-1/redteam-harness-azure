/** Thin client for the RedTeam Harness API (this harness's own backend, port 8013 by default). */

const configuredBase = import.meta.env.VITE_REDTEAM_BASE;

export const REDTEAM_BASE = (
  configuredBase ||
  `${window.location.protocol}//${window.location.hostname}:8013`
).replace(/\/+$/, "");

export class RedTeamError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

function detailOf(data: unknown): string | null {
  if (!data || typeof data !== "object") return null;
  const d = data as { detail?: unknown; error?: unknown };
  if (typeof d.detail === "string" && d.detail.trim()) return d.detail;
  if (Array.isArray(d.detail) && d.detail.length) {
    const parts = d.detail.slice(0, 4).map((item: any) => {
      const loc = Array.isArray(item?.loc) ? item.loc.join(".") : "";
      const msg = String(item?.msg || "invalid value").replace(/^Value error, /, "");
      return loc ? `${loc}: ${msg}` : msg;
    });
    return parts.join("; ");
  }
  if (typeof d.error === "string" && d.error.trim()) return d.error;
  return null;
}

export async function rt<T>(path: string, init: RequestInit = {}): Promise<T> {
  let res: Response;
  try {
    res = await fetch(REDTEAM_BASE + path, {
      ...init,
      headers: { "Content-Type": "application/json", ...(init.headers ?? {}) },
      cache: "no-store",
    });
  } catch {
    throw new RedTeamError(
      0,
      `RedTeam Harness is not reachable at ${REDTEAM_BASE}. Start the RedTeam backend service and reload this page.`,
    );
  }
  if (!res.ok) {
    let msg = `RedTeam Harness request failed (HTTP ${res.status}).`;
    try {
      const text = await res.text();
      msg = detailOf(JSON.parse(text)) || msg;
    } catch {
      /* keep default message */
    }
    throw new RedTeamError(res.status, msg);
  }
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

export const rtPost = <T>(path: string, body: unknown = {}) =>
  rt<T>(path, { method: "POST", body: JSON.stringify(body) });

export const rtPut = <T>(path: string, body: unknown = {}) =>
  rt<T>(path, { method: "PUT", body: JSON.stringify(body) });

export const rtPatch = <T>(path: string, body: unknown = {}) =>
  rt<T>(path, { method: "PATCH", body: JSON.stringify(body) });

export const rtDel = <T>(path: string) => rt<T>(path, { method: "DELETE" });
