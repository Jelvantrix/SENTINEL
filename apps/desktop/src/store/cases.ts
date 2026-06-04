import { create } from "zustand";

export interface Case {
  case_id: string;
  title: string;
  description: string;
  status: "open" | "active" | "review" | "closed";
  severity: number;
  created_by: string;
  assigned_to?: string;
  opened_at: string;
  closed_at?: string;
  tags: string[];
  linked_events: string[];
  linked_evidence: string[];
  notes: CaseNote[];
}

export interface CaseNote {
  note_id: string;
  content: string;
  created_by: string;
  created_at: string;
  is_pinned: boolean;
}

interface CasesState {
  cases: Case[];
  activeCaseId: string | null;
  loading: boolean;
  setCases: (cases: Case[]) => void;
  addCase: (c: Case) => void;
  setActiveCase: (id: string | null) => void;
  updateCase: (id: string, updates: Partial<Case>) => void;
  setLoading: (loading: boolean) => void;
}

export const useCasesStore = create<CasesState>((set) => ({
  cases: [],
  activeCaseId: null,
  loading: false,
  setCases: (cases) => set({ cases }),
  addCase: (c) => set((state) => ({ cases: [...state.cases, c] })),
  setActiveCase: (id) => set({ activeCaseId: id }),
  updateCase: (id, updates) =>
    set((state) => ({
      cases: state.cases.map((c) =>
        c.case_id === id ? { ...c, ...updates } : c
      ),
    })),
  setLoading: (loading) => set({ loading }),
}));
