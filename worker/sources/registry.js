/**
 * VynIP 2.0 unified multi-source health tracking, timeout, and failover helper.
 * Compatible with both Cloudflare Workers and VPS Node.js runtimes.
 */

const healthMap = new Map();

function ensureHealth(id, label) {
  let entry = healthMap.get(id);
  if (!entry) {
    entry = {
      id,
      label: label || id,
      okCount: 0,
      failCount: 0,
      consecutiveFailures: 0,
      lastStatus: "unknown",
      lastLatencyMs: null,
      lastError: null,
      lastCheckedAt: null,
    };
    healthMap.set(id, entry);
  }
  return entry;
}

export function recordSourceResult(id, label, ok, latencyMs, errorMessage) {
  const entry = ensureHealth(id, label);
  entry.lastCheckedAt = new Date().toISOString();
  entry.lastLatencyMs = Math.round(latencyMs);
  if (ok) {
    entry.okCount += 1;
    entry.consecutiveFailures = 0;
    entry.lastStatus = "healthy";
    entry.lastError = null;
  } else {
    entry.failCount += 1;
    entry.consecutiveFailures += 1;
    entry.lastStatus = entry.consecutiveFailures >= 3 ? "degraded" : "error";
    entry.lastError = errorMessage ? String(errorMessage).slice(0, 160) : "request_failed";
  }
}

/**
 * Runs a named upstream source with timing and health metrics.
 * Never throws; returns { id, label, ok, data?, latencyMs, error? }.
 */
export async function runSource(id, label, fn) {
  const started = Date.now();
  try {
    const data = await fn();
    const latencyMs = Date.now() - started;
    recordSourceResult(id, label, true, latencyMs, null);
    return { id, label, ok: true, data, latencyMs };
  } catch (err) {
    const latencyMs = Date.now() - started;
    const message = err instanceof Error ? err.message : "source_error";
    recordSourceResult(id, label, false, latencyMs, message);
    return { id, label, ok: false, latencyMs, error: message };
  }
}

/**
 * Runs multiple sources in parallel and returns all settled source results.
 */
export async function queryParallel(tasks) {
  return Promise.all(
    tasks.map((task) => runSource(task.id, task.label, task.run)),
  );
}

/**
 * Runs prioritized fallback sources sequentially until one succeeds.
 */
export async function queryFallback(tasks) {
  const attempts = [];
  for (const task of tasks) {
    const res = await runSource(task.id, task.label, task.run);
    attempts.push({
      id: res.id,
      label: res.label,
      ok: res.ok,
      latencyMs: res.latencyMs,
      ...(res.error ? { error: res.error } : {}),
    });
    if (res.ok) return { ok: true, source: res.id, data: res.data, attempts };
  }
  return { ok: false, source: null, data: null, attempts };
}

/** Returns current health snapshot of all observed upstream sources. */
export function getSourcesHealth() {
  return [...healthMap.values()].sort((a, b) => a.id.localeCompare(b.id));
}
