import React, { useState } from "react";

const mockEvidence = [
  { id: "EV-001", type: "Memory Dump", source: "SENTINEL-NODE-01", size: "4.2 GB", hash: "a3f2c8e1...b91e", collector: "operator-1", time: "14:25:00", status: "verified", chain: 3 },
  { id: "EV-002", type: "Network Capture", source: "SENTINEL-MONITOR", size: "847 MB", hash: "7b2d91f4...c82a", collector: "system", time: "14:23:15", status: "verified", chain: 2 },
  { id: "EV-003", type: "Disk Image", source: "SENTINEL-NODE-01", size: "120 GB", hash: "e91b3c7f...d42a", collector: "operator-2", time: "14:30:00", status: "acquiring", chain: 1 },
  { id: "EV-004", type: "Log File", source: "SENTINEL-MONITOR", size: "23 MB", hash: "1f8a2b3c...e71d", collector: "system", time: "14:22:00", status: "verified", chain: 2 },
  { id: "EV-005", type: "Registry Hive", source: "SENTINEL-NODE-01", size: "156 MB", hash: "c42a8e1f...b39c", collector: "operator-1", time: "14:28:00", status: "verified", chain: 2 },
  { id: "EV-006", type: "Malware Sample", source: "SENTINEL-NODE-01", size: "847 KB", hash: "d91e3c7f...a28b", collector: "sandbox", time: "14:26:00", status: "quarantined", chain: 4 },
];

const statusStyle: Record<string, { bg: string; color: string }> = {
  verified: { bg: "var(--s-low-bg)", color: "var(--s-low)" },
  acquiring: { bg: "var(--s-medium-bg)", color: "var(--s-medium)" },
  quarantined: { bg: "var(--s-critical-bg)", color: "var(--s-critical)" },
};

export const EvidenceView: React.FC = () => {
  const [tab, setTab] = useState<"artifacts" | "chain" | "notes">("artifacts");

  return (
    <div style={{ height: "100%", display: "flex", flexDirection: "column", overflow: "hidden" }} className="animate-fade-in">
      <style>{`
        .s-ev-header { padding: var(--s-4) var(--s-5); border-bottom: 1px solid var(--s-border); background: var(--s-bg-panel); display: flex; justify-content: space-between; align-items: center; }
        .s-ev-title { font-size: var(--s-text-xl); font-weight: var(--s-weight-bold); color: var(--s-text-heading); }
        .s-ev-tabs { display: flex; border-bottom: 1px solid var(--s-border); padding: 0 var(--s-5); background: var(--s-bg-panel); }
        .s-ev-tab { padding: var(--s-2_5) var(--s-4); font-size: var(--s-text-sm); font-weight: var(--s-weight-medium); color: var(--s-text-muted); border-bottom: 2px solid transparent; transition: all var(--s-transition-fast); }
        .s-ev-tab:hover { color: var(--s-text-primary); }
        .s-ev-tab[data-active="true"] { color: var(--s-text-accent); border-bottom-color: var(--s-accent); }
        .s-ev-body { flex: 1; overflow-y: auto; padding: var(--s-4) var(--s-5); }
        .s-ev-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(340px, 1fr)); gap: var(--s-4); }
        .s-ev-card { background: var(--s-bg-card); border: 1px solid var(--s-border); border-radius: var(--s-radius-lg); padding: var(--s-4); transition: all var(--s-transition-fast); cursor: pointer; }
        .s-ev-card:hover { border-color: var(--s-border-strong); box-shadow: var(--s-shadow-md); }
        .s-ev-card-header { display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: var(--s-3); }
        .s-ev-card-type { font-size: var(--s-text-base); font-weight: var(--s-weight-semibold); color: var(--s-text-heading); }
        .s-ev-card-id { font-size: var(--s-text-xs); color: var(--s-text-muted); font-family: var(--s-font-mono); }
        .s-ev-card-field { display: flex; justify-content: space-between; padding: var(--s-1) 0; font-size: var(--s-text-sm); }
        .s-ev-card-label { color: var(--s-text-muted); }
        .s-ev-card-value { color: var(--s-text-primary); font-family: var(--s-font-mono); font-size: var(--s-text-xs); }
        .s-ev-status { font-size: var(--s-text-2xs); font-weight: var(--s-weight-bold); padding: 2px 8px; border-radius: var(--s-radius-full); text-transform: uppercase; }
        .s-ev-integrity { display: flex; align-items: center; gap: var(--s-1); font-size: var(--s-text-xs); color: var(--s-low); margin-top: var(--s-3); padding-top: var(--s-2); border-top: 1px solid var(--s-border-subtle); }
      `}</style>

      <div className="s-ev-header">
        <div>
          <div className="s-ev-title">Evidence Vault</div>
          <div style={{ fontSize: "var(--s-text-sm)", color: "var(--s-text-muted)", marginTop: "var(--s-1)" }}>Immutable evidence storage with SHA-256 integrity and chain-of-custody tracking</div>
        </div>
        <button style={{ padding: "var(--s-2) var(--s-4)", background: "var(--s-accent)", color: "white", borderRadius: "var(--s-radius-md)", fontWeight: 600, fontSize: "var(--s-text-sm)" }}>Collect Artifact</button>
      </div>

      <div className="s-ev-tabs">
        <button className="s-ev-tab" data-active={tab === "artifacts"} onClick={() => setTab("artifacts")}>Artifacts ({mockEvidence.length})</button>
        <button className="s-ev-tab" data-active={tab === "chain"} onClick={() => setTab("chain")}>Chain of Custody</button>
        <button className="s-ev-tab" data-active={tab === "notes"} onClick={() => setTab("notes")}>Analyst Notes</button>
      </div>

      <div className="s-ev-body">
        <div className="s-ev-grid">
          {mockEvidence.map((ev) => (
            <div key={ev.id} className="s-ev-card">
              <div className="s-ev-card-header">
                <div>
                  <div className="s-ev-card-type">{ev.type}</div>
                  <div className="s-ev-card-id">{ev.id}</div>
                </div>
                <span className="s-ev-status" style={{ background: statusStyle[ev.status]?.bg, color: statusStyle[ev.status]?.color }}>{ev.status}</span>
              </div>
              <div className="s-ev-card-field"><span className="s-ev-card-label">Source</span><span className="s-ev-card-value">{ev.source}</span></div>
              <div className="s-ev-card-field"><span className="s-ev-card-label">Size</span><span className="s-ev-card-value">{ev.size}</span></div>
              <div className="s-ev-card-field"><span className="s-ev-card-label">SHA-256</span><span className="s-ev-card-value">{ev.hash}</span></div>
              <div className="s-ev-card-field"><span className="s-ev-card-label">Collected by</span><span className="s-ev-card-value">{ev.collector}</span></div>
              <div className="s-ev-card-field"><span className="s-ev-card-label">Chain entries</span><span className="s-ev-card-value">{ev.chain}</span></div>
              <div className="s-ev-integrity">{"\u2713"} Integrity verified</div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
