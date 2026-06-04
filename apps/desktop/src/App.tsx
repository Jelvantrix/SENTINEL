import React from "react";
import { useUiStore, ViewType } from "./store/ui";
import { Sidebar } from "./components/shared/Sidebar";
import { Header } from "./components/shared/Header";
import { InspectorPanel } from "./components/layout/InspectorPanel";
import { CommandPalette } from "./components/command/CommandPalette";
import { OverviewView } from "./views/OverviewView";
import { EventsView } from "./views/EventsView";
import { TimelineView } from "./views/TimelineView";
import { GraphView } from "./views/GraphView";
import { CaseView } from "./views/CaseView";
import { AlertsView } from "./views/AlertsView";
import { EvidenceView } from "./views/EvidenceView";
import { SearchView } from "./views/SearchView";
import { RulesView } from "./views/RulesView";
import { IntelligenceView } from "./views/IntelligenceView";
import { ForensicsView } from "./views/ForensicsView";
import { BaselineView } from "./views/BaselineView";
import { IdentityView } from "./views/IdentityView";
import { AssetsView } from "./views/AssetsView";
import { DeceptionView } from "./views/DeceptionView";
import { SandboxView } from "./views/SandboxView";
import { ResponseView } from "./views/ResponseView";
import { PentestView } from "./views/PentestView";
import { ReportsView } from "./views/ReportsView";
import { IntegrationsView } from "./views/IntegrationsView";
import { SettingsView } from "./views/SettingsView";
import { BrowserView } from "./views/BrowserView";
import { TerminalView } from "./views/TerminalView";

const viewMap: Record<ViewType, React.FC> = {
  overview: OverviewView,
  events: EventsView,
  timeline: TimelineView,
  graph: GraphView,
  cases: CaseView,
  alerts: AlertsView,
  evidence: EvidenceView,
  search: SearchView,
  rules: RulesView,
  intelligence: IntelligenceView,
  forensics: ForensicsView,
  baseline: BaselineView,
  identity: IdentityView,
  assets: AssetsView,
  deception: DeceptionView,
  sandbox: SandboxView,
  response: ResponseView,
  pentest: PentestView,
  browser: BrowserView,
  terminal: TerminalView,
  reports: ReportsView,
  integrations: IntegrationsView,
  settings: SettingsView,
};

const App: React.FC = () => {
  const activeView = useUiStore((s) => s.activeView);
  const inspectorOpen = useUiStore((s) => s.inspectorOpen);
  const commandPaletteOpen = useUiStore((s) => s.commandPaletteOpen);
  const ActiveComponent = viewMap[activeView] || OverviewView;

  return (
    <div className="s-app-shell">
      <Sidebar />
      <div className="s-app-main">
        <Header />
        <div className="s-app-content">
          <main className="s-app-viewport">
            <ActiveComponent />
          </main>
          {inspectorOpen && <InspectorPanel />}
        </div>
      </div>
      {commandPaletteOpen && <CommandPalette />}
      <style>{`
        .s-app-shell {
          display: flex;
          height: 100vh;
          width: 100vw;
          background: var(--s-bg-app);
          color: var(--s-text-primary);
          font-family: var(--s-font);
          overflow: hidden;
        }
        .s-app-main {
          flex: 1;
          display: flex;
          flex-direction: column;
          overflow: hidden;
          min-width: 0;
        }
        .s-app-content {
          flex: 1;
          display: flex;
          overflow: hidden;
        }
        .s-app-viewport {
          flex: 1;
          overflow: hidden;
          min-width: 0;
          background: var(--s-bg-app);
        }
      `}</style>
    </div>
  );
};

export default App;
