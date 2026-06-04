import { create } from "zustand";

export type ViewType =
  | "overview"
  | "events"
  | "timeline"
  | "graph"
  | "cases"
  | "alerts"
  | "evidence"
  | "search"
  | "rules"
  | "intelligence"
  | "forensics"
  | "baseline"
  | "identity"
  | "assets"
  | "deception"
  | "sandbox"
  | "response"
  | "pentest"
  | "browser"
  | "terminal"
  | "reports"
  | "integrations"
  | "settings";

export type ThemeMode = "dark" | "light";

export type WorkspaceMode =
  | "investigation"
  | "hunting"
  | "forensics"
  | "response"
  | "intelligence"
  | "pentest";

export interface Notification {
  id: string;
  type: "info" | "warning" | "error" | "success";
  title: string;
  message: string;
  timestamp: string;
}

export interface Breadcrumb {
  label: string;
  view?: ViewType;
  detail?: string;
}

interface UiState {
  activeView: ViewType;
  theme: ThemeMode;
  sidebarOpen: boolean;
  sidebarSection: string | null;
  inspectorOpen: boolean;
  inspectorEntity: { type: string; id: string; label?: string } | null;
  commandPaletteOpen: boolean;
  workspaceMode: WorkspaceMode;
  breadcrumbs: Breadcrumb[];
  notifications: Notification[];
  activeTabs: Record<string, string>;

  setActiveView: (view: ViewType) => void;
  setTheme: (theme: ThemeMode) => void;
  toggleTheme: () => void;
  toggleSidebar: () => void;
  setSidebarSection: (section: string | null) => void;
  openInspector: (entity: { type: string; id: string; label?: string }) => void;
  closeInspector: () => void;
  toggleCommandPalette: () => void;
  setWorkspaceMode: (mode: WorkspaceMode) => void;
  setBreadcrumbs: (crumbs: Breadcrumb[]) => void;
  addNotification: (n: Notification) => void;
  dismissNotification: (id: string) => void;
  setActiveTab: (context: string, tab: string) => void;
}

export const useUiStore = create<UiState>((set) => ({
  activeView: "overview",
  theme: "dark",
  sidebarOpen: true,
  sidebarSection: null,
  inspectorOpen: false,
  inspectorEntity: null,
  commandPaletteOpen: false,
  workspaceMode: "investigation",
  breadcrumbs: [],
  notifications: [],
  activeTabs: {},

  setActiveView: (view) =>
    set({ activeView: view, breadcrumbs: [{ label: viewLabel(view), view }] }),
  setTheme: (theme) => {
    document.documentElement.setAttribute("data-theme", theme);
    set({ theme });
  },
  toggleTheme: () =>
    set((s) => {
      const next = s.theme === "dark" ? "light" : "dark";
      document.documentElement.setAttribute("data-theme", next);
      return { theme: next };
    }),
  toggleSidebar: () => set((s) => ({ sidebarOpen: !s.sidebarOpen })),
  setSidebarSection: (section) =>
    set((s) => ({
      sidebarSection: s.sidebarSection === section ? null : section,
    })),
  openInspector: (entity) =>
    set({ inspectorOpen: true, inspectorEntity: entity }),
  closeInspector: () =>
    set({ inspectorOpen: false, inspectorEntity: null }),
  toggleCommandPalette: () =>
    set((s) => ({ commandPaletteOpen: !s.commandPaletteOpen })),
  setWorkspaceMode: (mode) => set({ workspaceMode: mode }),
  setBreadcrumbs: (crumbs) => set({ breadcrumbs: crumbs }),
  addNotification: (n) =>
    set((s) => ({ notifications: [n, ...s.notifications].slice(0, 50) })),
  dismissNotification: (id) =>
    set((s) => ({ notifications: s.notifications.filter((n) => n.id !== id) })),
  setActiveTab: (context, tab) =>
    set((s) => ({ activeTabs: { ...s.activeTabs, [context]: tab } })),
}));

function viewLabel(view: ViewType): string {
  const labels: Record<ViewType, string> = {
    overview: "Command Center",
    events: "Events",
    timeline: "Timeline",
    graph: "Graph Explorer",
    cases: "Cases",
    alerts: "Alerts",
    evidence: "Evidence Vault",
    search: "Search & Hunt",
    rules: "Rules & Detection",
    intelligence: "Intelligence",
    forensics: "Forensics",
    baseline: "Baseline & Analytics",
    identity: "Identity",
    assets: "Assets",
    deception: "Deception",
    sandbox: "Sandbox",
    response: "Response",
    pentest: "Ethical Hacking",
    browser: "Secure Browser",
    terminal: "Command Box",
    reports: "Reports",
    integrations: "Integrations",
    settings: "Settings",
  };
  return labels[view] || view;
}
