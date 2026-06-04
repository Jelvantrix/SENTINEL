import React, { useState } from "react";
import { useUiStore } from "../store/ui";

const identities = [
  { name: "operator-1", fullName: "Operator 1", type: "User", domain: "LOCAL", mfa: true, risk: 12, lastLogin: "Active now", groups: 3, status: "active" },
  { name: "admin", fullName: "Administrator", type: "Admin", domain: "LOCAL", mfa: true, risk: 25, lastLogin: "Active now", groups: 5, status: "active" },
  { name: "svc-monitor", fullName: "Monitoring Service", type: "Service", domain: "LOCAL", mfa: false, risk: 15, lastLogin: "Active now", groups: 2, status: "active" },
  { name: "svc-backup", fullName: "Backup Service", type: "Service", domain: "LOCAL", mfa: false, risk: 18, lastLogin: "2 hours ago", groups: 1, status: "active" },
  { name: "operator-2", fullName: "Operator 2", type: "User", domain: "LOCAL", mfa: true, risk: 8, lastLogin: "1 hour ago", groups: 2, status: "active" },
  { name: "svc-scanner", fullName: "Scanner Agent", type: "Service", domain: "LOCAL", mfa: false, risk: 20, lastLogin: "Active now", groups: 1, status: "active" },
];

export const IdentityView: React.FC = () => {
  const openInspector = useUiStore(s => s.openInspector);
  const [searchFilter, setSearchFilter] = useState("");
  const [typeFilter, setTypeFilter] = useState<string | null>(null);

  const filtered = identities.filter(id => {
    if (typeFilter && id.type !== typeFilter) return false;
    if (searchFilter && !id.name.toLowerCase().includes(searchFilter.toLowerCase()) && !id.fullName.toLowerCase().includes(searchFilter.toLowerCase())) return false;
    return true;
  });

  return (
    <div style={{ height: "100%", display: "flex", flexDirection: "column" }} className="animate-fade-in">
      <div style={{ padding: "var(--s-4) var(--s-5)", borderBottom: "1px solid var(--s-border)", background: "var(--s-bg-panel)" }}>
        <div style={{ fontSize: "var(--s-text-xl)", fontWeight: 700, color: "var(--s-text-heading)" }}>Identity Management</div>
        <div style={{ fontSize: "var(--s-text-sm)", color: "var(--s-text-muted)", marginTop: "var(--s-1)" }}>{identities.length} identities tracked &mdash; {identities.filter(i => !i.mfa).length} without MFA</div>
      </div>
      <div style={{ display: "flex", alignItems: "center", gap: "var(--s-3)", padding: "var(--s-3) var(--s-5)", borderBottom: "1px solid var(--s-border)", background: "var(--s-bg-panel)" }}>
        <input
          value={searchFilter}
          onChange={(e) => setSearchFilter(e.target.value)}
          placeholder="Filter identities..."
          style={{ flex: 1, maxWidth: 300, padding: "var(--s-1_5) var(--s-3)", background: "var(--s-bg-input)", border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-md)", fontSize: "var(--s-text-sm)", color: "var(--s-text-primary)" }}
        />
        <div style={{ display: "flex", gap: "var(--s-1)" }}>
          {["User", "Admin", "Service"].map(t => (
            <button key={t} onClick={() => setTypeFilter(typeFilter === t ? null : t)} style={{ padding: "var(--s-1) var(--s-2_5)", fontSize: "var(--s-text-xs)", fontWeight: 500, borderRadius: "var(--s-radius-full)", border: `1px solid ${typeFilter === t ? "var(--s-accent)" : "var(--s-border)"}`, color: typeFilter === t ? "var(--s-text-accent)" : "var(--s-text-muted)", background: typeFilter === t ? "var(--s-accent-muted)" : "transparent", cursor: "pointer" }}>{t}</button>
          ))}
        </div>
        <button style={{ marginLeft: "auto", padding: "var(--s-1_5) var(--s-3)", background: "var(--s-accent)", color: "white", borderRadius: "var(--s-radius-md)", fontWeight: 600, fontSize: "var(--s-text-xs)" }}>+ Add Identity</button>
      </div>
      <div style={{ flex: 1, overflow: "auto" }}>
        <table style={{ width: "100%", borderCollapse: "collapse" }}>
          <thead><tr>
            {["Username", "Display Name", "Type", "MFA", "Risk", "Last Login", "Groups", "Actions"].map(h => (
              <th key={h} style={{ position: "sticky", top: 0, background: "var(--s-bg-panel)", padding: "var(--s-2) var(--s-4)", fontSize: "var(--s-text-xs)", fontWeight: 600, textTransform: "uppercase", letterSpacing: "0.06em", color: "var(--s-text-muted)", borderBottom: "1px solid var(--s-border)", textAlign: "left" }}>{h}</th>
            ))}
          </tr></thead>
          <tbody>
            {filtered.map(id => (
              <tr key={id.name} onClick={() => openInspector({ type: "user", id: id.name, label: id.fullName })} style={{ cursor: "pointer", transition: "background 0.1s" }} onMouseEnter={e => (e.currentTarget.style.background = "var(--s-bg-hover)")} onMouseLeave={e => (e.currentTarget.style.background = "")}>
                <td style={{ padding: "var(--s-2_5) var(--s-4)", fontSize: "var(--s-text-sm)", fontWeight: 500, color: "var(--s-text-heading)", fontFamily: "var(--s-font-mono)", borderBottom: "1px solid var(--s-border-subtle)" }}>{id.name}</td>
                <td style={{ padding: "var(--s-2_5) var(--s-4)", fontSize: "var(--s-text-sm)", borderBottom: "1px solid var(--s-border-subtle)" }}>{id.fullName}</td>
                <td style={{ padding: "var(--s-2_5) var(--s-4)", fontSize: "var(--s-text-xs)", borderBottom: "1px solid var(--s-border-subtle)" }}><span style={{ padding: "1px 6px", borderRadius: "var(--s-radius-sm)", background: "var(--s-bg-badge)", fontWeight: 500 }}>{id.type}</span></td>
                <td style={{ padding: "var(--s-2_5) var(--s-4)", fontSize: "var(--s-text-sm)", borderBottom: "1px solid var(--s-border-subtle)" }}><span style={{ color: id.mfa ? "var(--s-low)" : "var(--s-critical)", fontWeight: 600 }}>{id.mfa ? "Enabled" : "Disabled"}</span></td>
                <td style={{ padding: "var(--s-2_5) var(--s-4)", fontSize: "var(--s-text-sm)", fontWeight: 600, color: id.risk > 60 ? "var(--s-critical)" : id.risk > 35 ? "var(--s-medium)" : "var(--s-low)", borderBottom: "1px solid var(--s-border-subtle)" }}>{id.risk}/100</td>
                <td style={{ padding: "var(--s-2_5) var(--s-4)", fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)", borderBottom: "1px solid var(--s-border-subtle)" }}>{id.lastLogin}</td>
                <td style={{ padding: "var(--s-2_5) var(--s-4)", fontSize: "var(--s-text-sm)", borderBottom: "1px solid var(--s-border-subtle)" }}>{id.groups}</td>
                <td style={{ padding: "var(--s-2_5) var(--s-4)", borderBottom: "1px solid var(--s-border-subtle)" }}>
                  <button onClick={(e) => { e.stopPropagation(); openInspector({ type: "user", id: id.name, label: id.fullName }); }} style={{ padding: "var(--s-1) var(--s-2)", fontSize: "var(--s-text-xs)", border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-sm)", color: "var(--s-text-muted)", cursor: "pointer" }}>Inspect</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
