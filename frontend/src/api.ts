import type { AllowlistEntry, ScanSnapshot, SimulationResult, SnapshotHistoryItem, UploadedSbomItem } from "./types";

const API_BASE = (import.meta.env.VITE_API_BASE || "").trim().replace(/\/+$/, "");

const TRANSIENT_STATUSES = new Set([502, 503, 504]);

async function fetchWithColdStartRetry(input: string, init?: RequestInit, maxAttempts = 4): Promise<Response> {
  const method = (init?.method || "GET").toUpperCase();
  const canRetry = method === "GET" || input.endsWith("/api/simulate");
  let lastErr: unknown;
  for (let attempt = 1; attempt <= (canRetry ? maxAttempts : 1); attempt += 1) {
    try {
      const res = await fetch(input, init);
      if (canRetry && TRANSIENT_STATUSES.has(res.status) && attempt < maxAttempts) {
        await new Promise((r) => setTimeout(r, attempt * 2500));
        continue;
      }
      return res;
    } catch (err) {
      lastErr = err;
      if (!canRetry || attempt >= maxAttempts) {
        throw err;
      }
      await new Promise((r) => setTimeout(r, attempt * 2500));
    }
  }
  throw lastErr instanceof Error ? lastErr : new Error("Network error while connecting to backend.");
}

async function reqJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetchWithColdStartRetry(`${API_BASE}${url}`, init);
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(err.detail || `HTTP ${res.status}`);
  }
  return res.json();
}

export function fetchLatestSnapshot(targetDomain?: string): Promise<ScanSnapshot> {
  const q = targetDomain ? `?target_domain=${encodeURIComponent(targetDomain)}` : "";
  return reqJson<ScanSnapshot>(`/api/snapshots/latest${q}`);
}

export function fetchSnapshotsHistory(targetDomain?: string): Promise<{ snapshots: SnapshotHistoryItem[] }> {
  const q = targetDomain ? `?target_domain=${encodeURIComponent(targetDomain)}` : "";
  return reqJson(`/api/snapshots${q}`);
}

export function fetchSnapshotDiff(snapshotId: string, baselineId: string): Promise<{ snapshot_id: string; baseline_id: string; events_count: number; events: any[] }> {
  return reqJson(`/api/snapshots/${encodeURIComponent(snapshotId)}/diff/${encodeURIComponent(baselineId)}`);
}

export function runScan(targetDomain: string, injectDrift = false, useLlm = true): Promise<ScanSnapshot> {
  return reqJson<ScanSnapshot>("/api/scan", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ target_domain: targetDomain, inject_drift: injectDrift, use_llm: useLlm }),
  });
}

export function simulateControls(targetDomain: string, controls: string[]): Promise<SimulationResult> {
  return reqJson<SimulationResult>("/api/simulate", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ target_domain: targetDomain, controls }),
  });
}

export function fetchAllowlist(): Promise<{ allowlist: AllowlistEntry[] }> {
  return reqJson("/api/allowlist");
}

export function addAllowlist(domain: string, owner: string, mode = "passive"): Promise<{ entry: AllowlistEntry }> {
  return reqJson("/api/allowlist", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ domain, owner, mode, approved_by: "SOC Admin" }),
  });
}

export function deleteAllowlist(domain: string): Promise<{ removed: string }> {
  return reqJson(`/api/allowlist/${encodeURIComponent(domain)}`, { method: "DELETE" });
}

export function fetchUploadedSboms(targetDomain: string): Promise<{ sboms: UploadedSbomItem[] }> {
  return reqJson(`/api/sboms?target_domain=${encodeURIComponent(targetDomain)}`);
}

export function deleteUploadedSbom(sbomId: number): Promise<{ deleted_id: number; snapshot: ScanSnapshot }> {
  return reqJson(`/api/sboms/${sbomId}`, { method: "DELETE" });
}

export function fetchAuditLogs(): Promise<{ logs: any[] }> {
  return reqJson("/api/audit-logs?limit=40");
}

export async function uploadSbom(
  targetDomain: string,
  file: File,
  targetHost?: string
): Promise<{ snapshot: ScanSnapshot; format: string; target_host?: string; packages_parsed: number; filename: string }> {
  const fd = new FormData();
  fd.append("target_domain", targetDomain);
  if (targetHost) fd.append("target_host", targetHost);
  fd.append("file", file);
  const res = await fetch(`${API_BASE}/api/sbom/upload`, {
    method: "POST",
    body: fd,
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(err.detail || `Upload failed (${res.status})`);
  }
  return res.json();
}

export function fetchBenchmarks(): Promise<any> {
  return reqJson("/api/benchmarks");
}

export async function exportBrief(snapshotId: string, format: "json" | "html" = "json"): Promise<void> {
  if (format === "html") {
    const directUrl = `${API_BASE}/api/export/${encodeURIComponent(snapshotId)}?format=html`;
    const win = window.open(directUrl, "_blank", "noopener,noreferrer");
    if (win) {
      return;
    }
  }
  const res = await fetch(`${API_BASE}/api/export/${encodeURIComponent(snapshotId)}?format=${format}`, {
    method: "GET",
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(err.detail || `Export failed (${res.status})`);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `KavachSurface_Brief_${snapshotId}.${format === "html" ? "html" : "json"}`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}
