import React from "react";
import { Activity } from "lucide-react";
import type { AssetRecord, DriftEvent, ScanSnapshot, SnapshotHistoryItem } from "../../types";
import { DriftTrendChart } from "../AnalyticsCharts";
import { EmptyState } from "../UiPrimitives";
import type { DrawerPayload } from "../EvidenceDrawer";

interface Props {
  snapshot: ScanSnapshot;
  history: SnapshotHistoryItem[];
  driftMode: "latest" | "cumulative";
  selectedBaselineId: string;
  cumulativeDrifts: DriftEvent[] | null;
  onSelectLatestMode: () => void;
  onSelectBaseline: (baselineId: string) => void;
  onCompareSelected: () => void;
  onOpenAssetDrawer: (a: AssetRecord) => void;
  onOpenDriftDrawer: (d: DrawerPayload) => void;
}

export const DriftScreen: React.FC<Props> = ({
  snapshot,
  history,
  driftMode,
  selectedBaselineId,
  cumulativeDrifts,
  onSelectLatestMode,
  onSelectBaseline,
  onCompareSelected,
  onOpenAssetDrawer,
  onOpenDriftDrawer,
}) => {
  const activeDrifts = driftMode === "cumulative" && cumulativeDrifts ? cumulativeDrifts : snapshot.drift_events;

  const inspectDrift = (ev: DriftEvent) => {
    const hostKey = String(ev.target || "").split(" ")[0];
    const matchedAsset = snapshot.assets.find(
      (a) => a.hostname === hostKey || String(ev.target || "").includes(a.hostname)
    );
    if (matchedAsset) {
      onOpenAssetDrawer(matchedAsset);
    } else {
      onOpenDriftDrawer({
        title: String(ev.target),
        subtitle: `Security Drift Event · ${ev.change_type}`,
        badge: ev.severity,
        details: [
          { label: "Previous Baseline", value: String(ev.previous_value) },
          { label: "Current Observed", value: String(ev.current_value) },
          { label: "Impact Details", value: String(ev.details) },
        ],
        evidenceList: [],
      });
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <DriftTrendChart history={history} />
      <div className="surface">
        <div className="surface-head">
          <div>
            <div className="surface-title">
              Continuous Change Ledger (
              {driftMode === "cumulative" && cumulativeDrifts
                ? `${cumulativeDrifts.length} vs Baseline`
                : `${snapshot.drift_events.length} vs t-1`}
              )
            </div>
            <div className="surface-sub">
              Detects shadow hosts, WAF removal, TLS downgrades/expiry, tech version drift, APIs, SBOMs &amp; CVEs
            </div>
          </div>
          <div className="subtabs" style={{ alignItems: "center" }}>
            <button
              type="button"
              className={`subtab ${driftMode === "latest" ? "active" : ""}`}
              onClick={onSelectLatestMode}
            >
              Latest (t vs t-1)
            </button>
            {history.length >= 2 && (
              <>
                <select
                  className="select-field"
                  aria-label="Select baseline snapshot for drift comparison"
                  value={selectedBaselineId || history[history.length - 1]?.snapshot_id || ""}
                  onChange={(e) => onSelectBaseline(e.target.value)}
                  style={{ height: 29, fontSize: 11 }}
                >
                  {history.map((h) => (
                    <option key={h.snapshot_id} value={h.snapshot_id}>
                      Baseline: {h.snapshot_id} ({h.created_at.slice(11, 19)})
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  className={`subtab ${driftMode === "cumulative" ? "active" : ""}`}
                  onClick={onCompareSelected}
                >
                  Compare vs Selected
                </button>
              </>
            )}
          </div>
        </div>

        {activeDrifts.length === 0 ? (
          <EmptyState
            icon={<Activity size={18} />}
            title="No Security Drifts Detected"
            description="No changes were found compared to the selected baseline. Use Inject Weekend Drift on finbank-demo.local to test multi-vector drift detection."
          />
        ) : (
          <div className="table-wrap">
            <table className="soc-table">
              <thead>
                <tr><th>Change Type</th><th>Target</th><th>Previous</th><th>Current</th><th>Severity</th><th>Details</th></tr>
              </thead>
              <tbody>
                {activeDrifts.map((ev) => (
                  <tr
                    key={ev.event_id}
                    className="clickable"
                    tabIndex={0}
                    onClick={() => inspectDrift(ev)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        inspectDrift(ev);
                      }
                    }}
                  >
                    <td><span className="badge b-amber">{ev.change_type}</span></td>
                    <td className="mono" style={{ fontWeight: 600 }}>{ev.target}</td>
                    <td className="mono" style={{ color: "#94a3b8" }}>{ev.previous_value}</td>
                    <td className="mono" style={{ color: "#22d3ee" }}>{ev.current_value}</td>
                    <td>
                      <span className={`badge ${ev.severity === "Critical" ? "b-red" : ev.severity === "High" ? "b-amber" : "b-blue"}`}>
                        {ev.severity}
                      </span>
                    </td>
                    <td>{ev.details}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
