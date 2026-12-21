import { createHash } from "node:crypto";
import { LimitError, UrlRejected, type Report } from "@vigil/core";
import type { AddressLookup } from "@vigil/netcheck";
import { limiter, type Limiter } from "./limit.js";
import { checkVisitorUrl, formatReport, scanSample } from "./scan.js";
import { visitorSummary } from "./visitor.js";

const BODY_LIMIT = 4096;
export const CHECK_DEADLINE_MS = 18_000;

export interface HandleDeps {
  now?: () => number;
  lookup?: AddressLookup;
  fetchImpl?: typeof fetch;
  fixtureDir?: string;
  limiter?: Limiter;
  checkTimeoutMs?: number;
  checkDeadlineMs?: number;
}

export function clientKey(request: Request): string {
  const forwarded = request.headers.get("x-forwarded-for") ?? "";
  const first = forwarded.split(",")[0]?.trim() ?? "";
  if (!first) return "anon";
  return createHash("sha256").update(first).digest("hex").slice(0, 16);
}

export async function handle(request: Request, deps: HandleDeps = {}): Promise<Response> {
  if (request.method === "GET") {
    return json(200, { ok: true, service: "vigil-demo", actions: ["sample", "check-url"] });
  }
  if (request.method !== "POST") return json(405, { ok: false, error: "Method is not allowed" });

  const type = request.headers.get("content-type") ?? "";
  if (!type.toLowerCase().startsWith("application/json")) {
    return json(400, { ok: false, error: "Request body must be JSON" });
  }
  const raw = await request.text();
  if (raw.length > BODY_LIMIT) return json(413, { ok: false, error: "Request is too large" });
  let body: unknown;
  try {
    body = JSON.parse(raw) as unknown;
  } catch {
    return json(400, { ok: false, error: "Request body must be JSON" });
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return json(400, { ok: false, error: "Request body must be a JSON object" });
  }
  const action = "action" in body ? body.action : undefined;
  if (action !== "sample" && action !== "check-url") {
    return json(400, { ok: false, error: "Action must be sample or check-url" });
  }

  const gate = deps.limiter ?? limiter;
  if (!gate.take(clientKey(request), deps.now?.() ?? Date.now())) {
    return json(429, { ok: false, error: "Too many checks. Wait a minute and try again." }, { "retry-after": "60" });
  }

  try {
    if (action === "sample") {
      const report = await scanSample(deps.fixtureDir, new Date());
      return json(200, reportBody(report));
    }
    const url = "url" in body ? body.url : undefined;
    if (typeof url !== "string") return json(400, { ok: false, error: "check-url requires a URL" });
    const checked = await withDeadline(
      checkVisitorUrl(url, {
        ...(deps.lookup ? { lookup: deps.lookup } : {}),
        ...(deps.fetchImpl ? { fetchImpl: deps.fetchImpl } : {}),
        ...(deps.checkTimeoutMs !== undefined ? { timeoutMs: deps.checkTimeoutMs } : {}),
      }),
      deps.checkDeadlineMs ?? CHECK_DEADLINE_MS,
    );
    return json(200, {
      ...reportBody(checked.report),
      visitor: visitorSummary(checked.report, checked.chain),
    });
  } catch (error) {
    if (error instanceof UrlRejected) return json(400, { ok: false, error: error.message });
    if (error instanceof LimitError) {
      const status = /timed out/i.test(error.message) ? 504 : 400;
      return json(status, { ok: false, error: error.message });
    }
    console.error("scan failed", error instanceof Error ? error.name : "Error");
    return json(500, { ok: false, error: "Scan failed" });
  }
}

function reportBody(report: Report): {
  ok: true;
  verdict: Report["verdict"];
  block_deploy: boolean;
  text: string;
  report: Report;
} {
  return {
    ok: true,
    verdict: report.verdict,
    block_deploy: report.blockDeploy,
    text: formatReport(report),
    report,
  };
}

async function withDeadline<T>(work: Promise<T>, timeoutMs: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const pending = work.then((value) => value, () => undefined);
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new LimitError("URL check timed out")), timeoutMs);
  });
  try {
    return await Promise.race([work, timeout]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
    void pending;
  }
}

function json(status: number, body: unknown, extra: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      ...extra,
    },
  });
}
