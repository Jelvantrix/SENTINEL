import React, { useState } from "react";

interface Report {
  id: string;
  title: string;
  type: string;
  created: string;
  status: "draft" | "review" | "published" | "exported";
  pages: number;
}

const defaultReports: Report[] = [
  { id: "RPT-001", title: "Incident Response Report - PowerShell Attack", type: "Incident", created: "Today 14:30", status: "draft", pages: 12 },
  { id: "RPT-002", title: "Weekly Threat Summary", type: "Summary", created: "Yesterday", status: "published", pages: 8 },
  { id: "RPT-003", title: "Penetration Test - Q2 2026", type: "Pentest", created: "2 days ago", status: "review", pages: 45 },
  { id: "RPT-004", title: "Compliance Audit - PCI-DSS", type: "Compliance", created: "1 week ago", status: "published", pages: 32 },
];
const templates = ["Incident Response", "Penetration Test", "Threat Summary", "Compliance Audit", "Executive Briefing", "Forensic Report"];

export const ReportsView: React.FC = () => {
  const [tab, setTab] = useState("reports");
  const [reports, setReports] = useState<Report[]>(defaultReports);
  const [showNew, setShowNew] = useState(false);
  const [exported, setExported] = useState<Set<string>>(new Set());

  const exportReport = (id: string) => {
    setExported(prev => new Set(prev).add(id));
    setReports(prev => prev.map(r => r.id === id ? { ...r, status: "exported" as const } : r));
  };

  const createReport = (template: string) => {
    const newId = `RPT-${(reports.length + 1).toString().padStart(3, "0")}`;
    setReports(prev => [...prev, {
      id: newId,
      title: `${template} - ${new Date().toLocaleDateString()}`,
      type: template.split(" ")[0],
      created: "Just now",
      status: "draft" as const,
      pages: 0,
    }]);
    setShowNew(false);
    setTab("reports");
  };

  return (
    <div style={{ height: "100%", display: "flex", flexDirection: "column" }} className="animate-fade-in">
      <div style={{ padding: "var(--s-4) var(--s-5)", borderBottom: "1px solid var(--s-border)", background: "var(--s-bg-panel)", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <div>
          <div style={{ fontSize: "var(--s-text-xl)", fontWeight: 700, color: "var(--s-text-heading)" }}>Reports & Export</div>
          <div style={{ fontSize: "var(--s-text-sm)", color: "var(--s-text-muted)", marginTop: "var(--s-1)" }}>Generate HTML, PDF, and portable case bundles with compliance mapping</div>
        </div>
        <button onClick={() => { setShowNew(!showNew); setTab("templates"); }} style={{ padding: "var(--s-2) var(--s-4)", background: "var(--s-accent)", color: "white", borderRadius: "var(--s-radius-md)", fontWeight: 600, fontSize: "var(--s-text-sm)", cursor: "pointer", border: "none" }}>+ New Report</button>
      </div>
      <div style={{ display: "flex", borderBottom: "1px solid var(--s-border)", padding: "0 var(--s-5)", background: "var(--s-bg-panel)" }}>
        {["reports", "templates", "exports"].map(t => (
          <button key={t} onClick={() => setTab(t)} style={{ padding: "var(--s-2_5) var(--s-4)", fontSize: "var(--s-text-sm)", fontWeight: 500, color: tab === t ? "var(--s-text-accent)" : "var(--s-text-muted)", borderBottom: tab === t ? "2px solid var(--s-accent)" : "2px solid transparent", background: "none", border: "none", cursor: "pointer", textTransform: "capitalize" }}>{t}</button>
        ))}
      </div>
      <div style={{ flex: 1, overflow: "auto", padding: "var(--s-5)" }}>
        {tab === "reports" && <div style={{ display: "flex", flexDirection: "column", gap: "var(--s-3)" }}>
          {reports.map(r => (
            <div key={r.id} style={{ background: "var(--s-bg-card)", border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-lg)", padding: "var(--s-4)", display: "flex", justifyContent: "space-between", alignItems: "center", cursor: "pointer", transition: "all 0.15s" }}>
              <div>
                <div style={{ fontSize: "var(--s-text-base)", fontWeight: 600, color: "var(--s-text-heading)" }}>{r.title}</div>
                <div style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)", marginTop: "var(--s-1)" }}>{r.id} &mdash; {r.type} &mdash; {r.created} &mdash; {r.pages} pages</div>
              </div>
              <div style={{ display: "flex", gap: "var(--s-2)", alignItems: "center" }}>
                <span style={{ fontSize: "var(--s-text-2xs)", fontWeight: 700, padding: "2px 8px", borderRadius: "var(--s-radius-full)", background: r.status === "published" ? "var(--s-low-bg)" : r.status === "review" ? "var(--s-medium-bg)" : r.status === "exported" ? "var(--s-info-bg)" : "var(--s-bg-badge)", color: r.status === "published" ? "var(--s-low)" : r.status === "review" ? "var(--s-medium)" : r.status === "exported" ? "var(--s-info)" : "var(--s-text-muted)", textTransform: "uppercase" }}>{r.status}</span>
                <button onClick={(e) => { e.stopPropagation(); exportReport(r.id); }} disabled={exported.has(r.id)} style={{ padding: "var(--s-1_5) var(--s-3)", fontSize: "var(--s-text-xs)", fontWeight: 500, border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-md)", color: exported.has(r.id) ? "var(--s-low)" : "var(--s-text-secondary)", cursor: exported.has(r.id) ? "default" : "pointer" }}>
                  {exported.has(r.id) ? "Exported" : "Export"}
                </button>
              </div>
            </div>
          ))}
        </div>}
        {tab === "templates" && <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(220px, 1fr))", gap: "var(--s-3)" }}>
          {templates.map(t => (
            <div key={t} onClick={() => createReport(t)} style={{ background: "var(--s-bg-card)", border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-lg)", padding: "var(--s-4)", cursor: "pointer", textAlign: "center", transition: "all 0.15s" }}>
              <div style={{ fontSize: 24, marginBottom: "var(--s-2)", color: "var(--s-text-accent)" }}>{"\u2637"}</div>
              <div style={{ fontSize: "var(--s-text-sm)", fontWeight: 600, color: "var(--s-text-heading)" }}>{t}</div>
              <div style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)", marginTop: "var(--s-1)" }}>Click to create</div>
            </div>
          ))}
        </div>}
        {tab === "exports" && (
          exported.size === 0 ? (
            <div style={{ display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", height: 250, color: "var(--s-text-muted)", gap: "var(--s-3)" }}>
              <div style={{ fontSize: 40, opacity: 0.3 }}>{"\u2637"}</div>
              <div style={{ fontSize: "var(--s-text-md)", fontWeight: 500 }}>No exports yet</div>
              <div style={{ fontSize: "var(--s-text-sm)" }}>Export a report from the Reports tab to see it here</div>
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: "var(--s-3)" }}>
              {reports.filter(r => exported.has(r.id)).map(r => (
                <div key={r.id} style={{ background: "var(--s-bg-card)", border: "1px solid var(--s-border)", borderRadius: "var(--s-radius-lg)", padding: "var(--s-4)", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <div>
                    <div style={{ fontSize: "var(--s-text-base)", fontWeight: 600, color: "var(--s-text-heading)" }}>{r.title}</div>
                    <div style={{ fontSize: "var(--s-text-xs)", color: "var(--s-text-muted)" }}>Exported as PDF &mdash; {r.pages} pages</div>
                  </div>
                  <span style={{ fontSize: "var(--s-text-2xs)", fontWeight: 700, padding: "2px 8px", borderRadius: "var(--s-radius-full)", background: "var(--s-low-bg)", color: "var(--s-low)", textTransform: "uppercase" }}>Complete</span>
                </div>
              ))}
            </div>
          )
        )}
      </div>
    </div>
  );
};
