import React from "react";
import { useUiStore } from "../../store/ui";

export const Header: React.FC = () => {
  const { toggleCommandPalette, toggleTheme, theme, breadcrumbs, workspaceMode, setWorkspaceMode, notifications } = useUiStore();

  const unread = notifications.length;
  const modes = [
    { id: "investigation" as const, label: "Investigation" },
    { id: "hunting" as const, label: "Hunting" },
    { id: "forensics" as const, label: "Forensics" },
    { id: "response" as const, label: "Response" },
    { id: "intelligence" as const, label: "Intel" },
    { id: "pentest" as const, label: "Pentest" },
  ];

  return (
    <header className="s-topbar">
      <style>{`
        .s-topbar {
          height: var(--s-topbar-height);
          background: var(--s-bg-topbar);
          border-bottom: 1px solid var(--s-border);
          display: flex;
          align-items: center;
          justify-content: space-between;
          padding: 0 var(--s-4);
          flex-shrink: 0;
          gap: var(--s-4);
          z-index: var(--s-z-sticky);
        }
        .s-topbar-left { display: flex; align-items: center; gap: var(--s-3); flex: 1; min-width: 0; }
        .s-topbar-center { display: flex; align-items: center; gap: var(--s-1); }
        .s-topbar-right { display: flex; align-items: center; gap: var(--s-2); flex-shrink: 0; }

        .s-breadcrumbs { display: flex; align-items: center; gap: var(--s-1); font-size: var(--s-text-sm); }
        .s-breadcrumb { color: var(--s-text-muted); }
        .s-breadcrumb:last-child { color: var(--s-text-primary); font-weight: var(--s-weight-medium); }
        .s-breadcrumb-sep { color: var(--s-text-disabled); font-size: var(--s-text-xs); margin: 0 2px; }

        .s-search-trigger {
          display: flex; align-items: center; gap: var(--s-2);
          background: var(--s-bg-input);
          border: 1px solid var(--s-border);
          border-radius: var(--s-radius-md);
          padding: var(--s-1_5) var(--s-3);
          font-size: var(--s-text-sm);
          color: var(--s-text-muted);
          cursor: pointer;
          min-width: 220px;
          transition: all var(--s-transition-fast);
        }
        .s-search-trigger:hover {
          border-color: var(--s-border-strong);
          background: var(--s-bg-hover);
        }
        .s-search-trigger kbd {
          font-family: var(--s-font);
          font-size: var(--s-text-2xs);
          background: var(--s-bg-elevated);
          border: 1px solid var(--s-border-strong);
          border-radius: 3px;
          padding: 0px 4px;
          color: var(--s-text-muted);
          margin-left: auto;
        }

        .s-workspace-switcher {
          display: flex; align-items: center; gap: 0;
          background: var(--s-bg-input);
          border: 1px solid var(--s-border);
          border-radius: var(--s-radius-md);
          overflow: hidden;
        }
        .s-ws-btn {
          padding: var(--s-1) var(--s-2_5);
          font-size: var(--s-text-2xs);
          font-weight: var(--s-weight-medium);
          text-transform: uppercase;
          letter-spacing: var(--s-tracking-wide);
          color: var(--s-text-muted);
          transition: all var(--s-transition-fast);
          white-space: nowrap;
        }
        .s-ws-btn:hover { background: var(--s-bg-hover); color: var(--s-text-primary); }
        .s-ws-btn[data-active="true"] {
          background: var(--s-accent-muted);
          color: var(--s-text-accent);
        }

        .s-topbar-btn {
          display: flex; align-items: center; justify-content: center;
          width: 32px; height: 32px;
          border-radius: var(--s-radius-md);
          color: var(--s-text-muted);
          font-size: 16px;
          transition: all var(--s-transition-fast);
          position: relative;
        }
        .s-topbar-btn:hover { background: var(--s-bg-hover); color: var(--s-text-primary); }
        .s-notif-dot {
          position: absolute; top: 4px; right: 4px;
          width: 7px; height: 7px;
          background: var(--s-critical);
          border-radius: 50%;
          border: 1.5px solid var(--s-bg-topbar);
        }
        .s-status-dot {
          width: 8px; height: 8px;
          border-radius: 50%;
          background: var(--s-online);
          box-shadow: 0 0 6px var(--s-online);
        }
      `}</style>

      <div className="s-topbar-left">
        <div className="s-breadcrumbs">
          {breadcrumbs.length > 0
            ? breadcrumbs.map((crumb, i) => (
                <React.Fragment key={i}>
                  {i > 0 && <span className="s-breadcrumb-sep">/</span>}
                  <span className="s-breadcrumb">{crumb.label}</span>
                </React.Fragment>
              ))
            : <span className="s-breadcrumb" style={{ color: "var(--s-text-heading)", fontWeight: 600 }}>Command Center</span>
          }
        </div>
      </div>

      <div className="s-topbar-center">
        <button className="s-search-trigger" onClick={toggleCommandPalette}>
          <span>{"\u2315"}</span>
          <span>Search or run command...</span>
          <kbd>Ctrl K</kbd>
        </button>
      </div>

      <div className="s-topbar-right">
        <div className="s-workspace-switcher">
          {modes.map((m) => (
            <button
              key={m.id}
              className="s-ws-btn"
              data-active={workspaceMode === m.id}
              onClick={() => setWorkspaceMode(m.id)}
            >
              {m.label}
            </button>
          ))}
        </div>

        <button className="s-topbar-btn" onClick={toggleTheme} title={`Switch to ${theme === "dark" ? "light" : "dark"} mode`}>
          {theme === "dark" ? "\u263E" : "\u2600"}
        </button>

        <button className="s-topbar-btn" title="Notifications">
          {"\u266A"}
          {unread > 0 && <span className="s-notif-dot" />}
        </button>

        <div className="s-status-dot" title="System Online" />
      </div>
    </header>
  );
};
