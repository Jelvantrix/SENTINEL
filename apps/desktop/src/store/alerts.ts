import { create } from "zustand";

export interface Alert {
  alert_id: string;
  rule_id: string;
  rule_name: string;
  severity: number;
  confidence: number;
  explanation_chain: string;
  status: "new" | "acknowledged" | "investigating" | "resolved" | "dismissed";
  case_id?: string;
  created_at: string;
  event_ids: string[];
}

interface AlertsState {
  alerts: Alert[];
  loading: boolean;
  setAlerts: (alerts: Alert[]) => void;
  addAlert: (alert: Alert) => void;
  updateAlertStatus: (
    id: string,
    status: Alert["status"]
  ) => void;
  setLoading: (loading: boolean) => void;
}

export const useAlertsStore = create<AlertsState>((set) => ({
  alerts: [],
  loading: false,
  setAlerts: (alerts) => set({ alerts }),
  addAlert: (alert) => set((s) => ({ alerts: [...s.alerts, alert] })),
  updateAlertStatus: (id, status) =>
    set((s) => ({
      alerts: s.alerts.map((a) =>
        a.alert_id === id ? { ...a, status } : a
      ),
    })),
  setLoading: (loading) => set({ loading }),
}));
