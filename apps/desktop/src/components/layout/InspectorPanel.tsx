import React from "react";
import { useUiStore } from "../../store/ui";

export const InspectorPanel: React.FC = () => {
  const { inspectorOpen, inspectorEntity, closeInspector } = useUiStore();

  if (!inspectorOpen || !inspectorEntity) return null;

  const entityMeta: Record<string, { icon: string; color: string; fields: { label: string; value: string }[] }> = {
    host: { icon: "\u2338", color: "var(--s-info)", fields: [
      { label: "Hostname", value: inspectorEntity.label || "SENTINEL-NODE-01" }, { label: "IP Address", value: "127.0.0.1" },
      { label: "OS", value: "Linux" }, { label: "Risk Score", value: "18/100" },
      { label: "Last Seen", value: "Active now" }, { label: "Status", value: "Online" },
      { label: "Criticality", value: "High" }, { label: "Domain", value: "LOCAL" },
    ]},
    process: { icon: "\u25B7", color: "var(--s-medium)", fields: [
      { label: "Name", value: "powershell.exe" }, { label: "PID", value: "4892" },
      { label: "Parent", value: "explorer.exe (1204)" }, { label: "User", value: "operator-1" },
      { label: "Command Line", value: "powershell -enc SQBFAFg..." }, { label: "Start Time", value: "14:23:01 UTC" },
      { label: "Integrity", value: "High" },
    ]},
    user: { icon: "\u2302", color: "var(--s-accent)", fields: [
      { label: "Username", value: inspectorEntity.id || "operator-1" }, { label: "Display Name", value: inspectorEntity.label || "Operator 1" },
      { label: "Domain", value: "LOCAL" }, { label: "Groups", value: "Operators, Admins" },
      { label: "MFA Status", value: "Enabled" }, { label: "Last Login", value: "Active now" },
      { label: "Risk Score", value: "12/100" }, { label: "Trust Level", value: "High" },
    ]},
    file: { icon: "\u25A2", color: "var(--s-high)", fields: [
      { label: "Filename", value: "update.exe" }, { label: "Path", value: "/tmp/" },
      { label: "Size", value: "847 KB" }, { label: "SHA-256", value: "a3f2c8...e91b" },
      { label: "First Seen", value: "Today 14:22 UTC" }, { label: "Entropy", value: "7.82 (High)" },
      { label: "Verdict", value: "Suspicious" },
    ]},
    alert: { icon: "\u26A0", color: "var(--s-critical)", fields: [
      { label: "Rule", value: inspectorEntity.label || "Detection Rule" }, { label: "Severity", value: "Critical (9.2)" },
      { label: "Source", value: "SENTINEL-NODE-01" }, { label: "Time", value: "14:23:02 UTC" },
      { label: "MITRE", value: "T1059.001 - PowerShell" }, { label: "Status", value: "New" },
    ]},
  };

  const meta = entityMeta[inspectorEntity.type] || entityMeta["host"];

  return (
    <aside className="s-inspector">
      <style>{`
        .s-inspector {
          width: var(--s-inspector-width);
          background: var(--s-bg-inspector);
          border-left: 1px solid var(--s-border);
          display: flex; flex-direction: column;
          flex-shrink: 0;
          animation: slideInRight var(--s-duration-slow) var(--s-ease);
          overflow: hidden;
        }
        .s-inspector-header {
          display: flex; align-items: center; justify-content: space-between;
          padding: var(--s-3) var(--s-4);
          border-bottom: 1px solid var(--s-border);
          flex-shrink: 0;
        }
        .s-inspector-title { display: flex; align-items: center; gap: var(--s-2); }
        .s-inspector-icon { font-size: 18px; }
        .s-inspector-name {
          font-size: var(--s-text-base);
          font-weight: var(--s-weight-semibold);
          color: var(--s-text-heading);
        }
        .s-inspector-type {
          font-size: var(--s-text-2xs);
          text-transform: uppercase;
          letter-spacing: var(--s-tracking-wider);
          color: var(--s-text-muted);
          font-weight: var(--s-weight-semibold);
        }
        .s-inspector-close {
          width: 28px; height: 28px;
          display: flex; align-items: center; justify-content: center;
          border-radius: var(--s-radius-sm);
          color: var(--s-text-muted);
          font-size: 14px;
          transition: all var(--s-transition-fast);
        }
        .s-inspector-close:hover { background: var(--s-bg-hover); color: var(--s-text-primary); }
        .s-inspector-body { flex: 1; overflow-y: auto; padding: var(--s-4); }
        .s-inspector-section {
          margin-bottom: var(--s-5);
        }
        .s-inspector-section-title {
          font-size: var(--s-text-xs);
          font-weight: var(--s-weight-semibold);
          text-transform: uppercase;
          letter-spacing: var(--s-tracking-wider);
          color: var(--s-text-muted);
          margin-bottom: var(--s-3);
          padding-bottom: var(--s-1_5);
          border-bottom: 1px solid var(--s-border-subtle);
        }
        .s-inspector-field {
          display: flex; justify-content: space-between; align-items: baseline;
          padding: var(--s-1_5) 0;
          border-bottom: 1px solid var(--s-border-subtle);
        }
        .s-inspector-field-label {
          font-size: var(--s-text-sm);
          color: var(--s-text-muted);
          flex-shrink: 0;
        }
        .s-inspector-field-value {
          font-size: var(--s-text-sm);
          color: var(--s-text-primary);
          text-align: right;
          font-family: var(--s-font-mono);
          max-width: 60%;
          overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
        }
        .s-inspector-actions {
          display: flex; flex-wrap: wrap; gap: var(--s-2);
          margin-top: var(--s-3);
        }
        .s-inspector-action-btn {
          padding: var(--s-1_5) var(--s-3);
          font-size: var(--s-text-xs);
          font-weight: var(--s-weight-medium);
          border-radius: var(--s-radius-md);
          border: 1px solid var(--s-border);
          color: var(--s-text-secondary);
          transition: all var(--s-transition-fast);
        }
        .s-inspector-action-btn:hover {
          background: var(--s-bg-hover);
          border-color: var(--s-border-strong);
          color: var(--s-text-primary);
        }
        .s-inspector-tabs {
          display: flex; border-bottom: 1px solid var(--s-border);
          padding: 0 var(--s-4);
        }
        .s-inspector-tab {
          padding: var(--s-2) var(--s-3);
          font-size: var(--s-text-xs);
          font-weight: var(--s-weight-medium);
          color: var(--s-text-muted);
          border-bottom: 2px solid transparent;
          transition: all var(--s-transition-fast);
        }
        .s-inspector-tab:hover { color: var(--s-text-primary); }
        .s-inspector-tab[data-active="true"] {
          color: var(--s-text-accent);
          border-bottom-color: var(--s-accent);
        }
        .s-related-item {
          display: flex; align-items: center; gap: var(--s-2);
          padding: var(--s-2) var(--s-3);
          border-radius: var(--s-radius-md);
          font-size: var(--s-text-sm);
          color: var(--s-text-secondary);
          cursor: pointer;
          transition: background var(--s-transition-fast);
        }
        .s-related-item:hover { background: var(--s-bg-hover); color: var(--s-text-primary); }
      `}</style>

      <div className="s-inspector-header">
        <div className="s-inspector-title">
          <span className="s-inspector-icon" style={{ color: meta.color }}>{meta.icon}</span>
          <div>
            <div className="s-inspector-name">{inspectorEntity.label || inspectorEntity.id}</div>
            <div className="s-inspector-type">{inspectorEntity.type}</div>
          </div>
        </div>
        <button className="s-inspector-close" onClick={closeInspector}>{"\u2715"}</button>
      </div>

      <div className="s-inspector-tabs">
        <button className="s-inspector-tab" data-active="true">Details</button>
        <button className="s-inspector-tab">Events</button>
        <button className="s-inspector-tab">Timeline</button>
        <button className="s-inspector-tab">Related</button>
        <button className="s-inspector-tab">Notes</button>
      </div>

      <div className="s-inspector-body">
        <div className="s-inspector-section">
          <div className="s-inspector-section-title">Properties</div>
          {meta.fields.map((f) => (
            <div className="s-inspector-field" key={f.label}>
              <span className="s-inspector-field-label">{f.label}</span>
              <span className="s-inspector-field-value">{f.value}</span>
            </div>
          ))}
        </div>

        <div className="s-inspector-section">
          <div className="s-inspector-section-title">Actions</div>
          <div className="s-inspector-actions">
            <button className="s-inspector-action-btn">Investigate</button>
            <button className="s-inspector-action-btn">Add to Case</button>
            <button className="s-inspector-action-btn">Tag</button>
            <button className="s-inspector-action-btn">Isolate</button>
            <button className="s-inspector-action-btn">Export</button>
          </div>
        </div>

        <div className="s-inspector-section">
          <div className="s-inspector-section-title">Related Entities</div>
          <div className="s-related-item">{"\u2338"} srv-web-01 (Server)</div>
          <div className="s-related-item">{"\u2302"} admin@corp.local (Identity)</div>
          <div className="s-related-item">{"\u25A2"} config.ini (File)</div>
          <div className="s-related-item">{"\u26A0"} Alert: Lateral Movement Detected</div>
        </div>
      </div>
    </aside>
  );
};
