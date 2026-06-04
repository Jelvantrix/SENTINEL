import React from "react";
import { useUiStore, ViewType } from "../../store/ui";

interface NavSection {
  id: string;
  label: string;
  icon: string;
  items: { id: ViewType; label: string; icon: string; badge?: number }[];
}

const navSections: NavSection[] = [
  {
    id: "core", label: "CORE", icon: "",
    items: [
      { id: "overview", label: "Command Center", icon: "\u25C8" },
      { id: "events", label: "Events", icon: "\u2261" },
      { id: "timeline", label: "Timeline", icon: "\u2500" },
      { id: "graph", label: "Graph Explorer", icon: "\u25C9" },
    ],
  },
  {
    id: "investigate", label: "INVESTIGATE", icon: "",
    items: [
      { id: "cases", label: "Cases", icon: "\u25A3" },
      { id: "alerts", label: "Alerts & Triage", icon: "\u26A0", badge: 12 },
      { id: "evidence", label: "Evidence Vault", icon: "\u229E" },
      { id: "search", label: "Search & Hunt", icon: "\u2315" },
    ],
  },
  {
    id: "detect", label: "DETECT & ANALYZE", icon: "",
    items: [
      { id: "rules", label: "Rules & Detection", icon: "\u2263" },
      { id: "intelligence", label: "Intelligence", icon: "\u2302" },
      { id: "forensics", label: "Forensics", icon: "\u2318" },
      { id: "baseline", label: "Baseline & Analytics", icon: "\u223F" },
    ],
  },
  {
    id: "manage", label: "ASSET MANAGEMENT", icon: "",
    items: [
      { id: "identity", label: "Identity", icon: "\u2302" },
      { id: "assets", label: "Assets", icon: "\u2338" },
    ],
  },
  {
    id: "defend", label: "ACTIVE DEFENSE", icon: "",
    items: [
      { id: "deception", label: "Deception", icon: "\u2740" },
      { id: "sandbox", label: "Sandbox", icon: "\u2610" },
      { id: "response", label: "Response", icon: "\u21BB" },
    ],
  },
  {
    id: "pentest", label: "ETHICAL HACKING", icon: "",
    items: [
      { id: "pentest", label: "Pentest Suite", icon: "\u2694" },
    ],
  },
  {
    id: "tools", label: "TOOLS", icon: "",
    items: [
      { id: "browser", label: "Secure Browser", icon: "\u2301" },
      { id: "terminal", label: "Command Box", icon: "\u2588" },
    ],
  },
  {
    id: "output", label: "OUTPUT", icon: "",
    items: [
      { id: "reports", label: "Reports", icon: "\u2637" },
      { id: "integrations", label: "Integrations", icon: "\u2B1F" },
      { id: "settings", label: "Settings", icon: "\u2699" },
    ],
  },
];

export const Sidebar: React.FC = () => {
  const { activeView, setActiveView, sidebarOpen, toggleSidebar, sidebarSection, setSidebarSection } = useUiStore();

  return (
    <nav className="s-sidebar" data-collapsed={!sidebarOpen}>
      <style>{`
        .s-sidebar {
          width: var(--s-sidebar-width);
          background: var(--s-bg-sidebar);
          border-right: 1px solid var(--s-border);
          display: flex;
          flex-direction: column;
          flex-shrink: 0;
          overflow: hidden;
          transition: width var(--s-transition);
          user-select: none;
        }
        .s-sidebar[data-collapsed="true"] { width: var(--s-sidebar-collapsed); }
        .s-sidebar-header {
          padding: var(--s-3) var(--s-4);
          border-bottom: 1px solid var(--s-border);
          display: flex;
          align-items: center;
          gap: var(--s-2);
          height: var(--s-topbar-height);
          flex-shrink: 0;
          cursor: pointer;
        }
        .s-sidebar-header:hover { background: var(--s-bg-hover); }
        .s-sidebar-brand {
          font-weight: 700; font-size: var(--s-text-lg);
          letter-spacing: var(--s-tracking-wide);
          color: var(--s-text-heading);
          white-space: nowrap;
          opacity: 1;
          transition: opacity var(--s-transition);
        }
        .s-sidebar[data-collapsed="true"] .s-sidebar-brand { opacity: 0; width: 0; }
        .s-sidebar-body {
          flex: 1; overflow-y: auto; overflow-x: hidden;
          padding: var(--s-2) 0;
        }
        .s-sidebar-section { margin-bottom: var(--s-1); }
        .s-sidebar-section-label {
          padding: var(--s-2) var(--s-4);
          font-size: var(--s-text-2xs);
          font-weight: var(--s-weight-semibold);
          text-transform: uppercase;
          letter-spacing: var(--s-tracking-widest);
          color: var(--s-text-muted);
          white-space: nowrap;
          cursor: pointer;
          display: flex; align-items: center; justify-content: space-between;
          transition: color var(--s-transition-fast);
        }
        .s-sidebar-section-label:hover { color: var(--s-text-secondary); }
        .s-sidebar[data-collapsed="true"] .s-sidebar-section-label { font-size: 0; padding: var(--s-1) 0; }
        .s-sidebar-section-items { overflow: hidden; transition: max-height var(--s-transition); }
        .s-nav-item {
          display: flex; align-items: center; gap: var(--s-2);
          width: 100%;
          padding: var(--s-1_5) var(--s-4);
          font-size: var(--s-text-md);
          color: var(--s-text-secondary);
          text-align: left;
          transition: all var(--s-transition-fast);
          border-left: 2px solid transparent;
          white-space: nowrap;
          position: relative;
        }
        .s-nav-item:hover { background: var(--s-bg-hover); color: var(--s-text-primary); }
        .s-nav-item[data-active="true"] {
          background: var(--s-bg-selected);
          color: var(--s-text-accent);
          border-left-color: var(--s-accent);
          font-weight: var(--s-weight-medium);
        }
        .s-nav-icon {
          width: 20px; text-align: center; flex-shrink: 0;
          font-size: 14px; opacity: 0.8;
        }
        .s-nav-item[data-active="true"] .s-nav-icon { opacity: 1; }
        .s-nav-label {
          opacity: 1; transition: opacity var(--s-transition);
          flex: 1;
        }
        .s-sidebar[data-collapsed="true"] .s-nav-label { opacity: 0; width: 0; }
        .s-nav-badge {
          font-size: var(--s-text-2xs);
          font-weight: var(--s-weight-bold);
          background: var(--s-critical);
          color: white;
          padding: 1px 6px;
          border-radius: var(--s-radius-full);
          line-height: 1.4;
        }
        .s-sidebar[data-collapsed="true"] .s-nav-badge {
          position: absolute; top: 4px; right: 6px;
          padding: 0px 4px; font-size: 9px;
        }
        .s-sidebar-footer {
          border-top: 1px solid var(--s-border);
          padding: var(--s-2) var(--s-3);
          display: flex; align-items: center; gap: var(--s-2);
        }
        .s-sidebar-collapse-btn {
          width: 100%; display: flex; align-items: center; justify-content: center;
          padding: var(--s-2);
          font-size: var(--s-text-sm);
          color: var(--s-text-muted);
          transition: color var(--s-transition-fast);
        }
        .s-sidebar-collapse-btn:hover { color: var(--s-text-primary); }
      `}</style>

      <div className="s-sidebar-header" onClick={toggleSidebar}>
        <span className="s-sidebar-brand" style={{ fontWeight: 800, fontSize: 'var(--s-text-lg)', letterSpacing: 'var(--s-tracking-widest)', color: 'var(--s-text-heading)' }}>SENTINEL</span>
      </div>

      <div className="s-sidebar-body">
        {navSections.map((section) => (
          <div className="s-sidebar-section" key={section.id}>
            {sidebarOpen && (
              <div
                className="s-sidebar-section-label"
                onClick={() => setSidebarSection(section.id)}
              >
                {section.label}
                <span style={{ fontSize: 10, transition: "transform var(--s-transition)", transform: sidebarSection === section.id ? "rotate(180deg)" : "none" }}>
                  {"\u25BC"}
                </span>
              </div>
            )}
            <div
              className="s-sidebar-section-items"
              style={{ maxHeight: (!sidebarOpen || sidebarSection === null || sidebarSection !== section.id) && sidebarSection !== null && sidebarOpen ? 0 : 500 }}
            >
              {section.items.map((item) => (
                <button
                  key={item.id}
                  className="s-nav-item"
                  data-active={activeView === item.id}
                  onClick={() => setActiveView(item.id)}
                  title={item.label}
                >
                  <span className="s-nav-icon">{item.icon}</span>
                  <span className="s-nav-label">{item.label}</span>
                  {item.badge && <span className="s-nav-badge">{item.badge}</span>}
                </button>
              ))}
            </div>
          </div>
        ))}
      </div>

      <div className="s-sidebar-footer">
        <button className="s-sidebar-collapse-btn" onClick={toggleSidebar}>
          {sidebarOpen ? "\u25C0 Collapse" : "\u25B6"}
        </button>
      </div>
    </nav>
  );
};
