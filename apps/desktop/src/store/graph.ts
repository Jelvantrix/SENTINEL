import { create } from "zustand";

export interface GraphNode {
  id: string;
  label: string;
  entity_type: string;
  entity_ref: string;
  trust_score?: number;
  risk_score?: number;
  is_suspicious: boolean;
  x?: number;
  y?: number;
  size?: number;
  color?: string;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  relationship_type: string;
  weight: number;
  is_causal: boolean;
  label?: string;
  color?: string;
}

interface GraphState {
  nodes: GraphNode[];
  edges: GraphEdge[];
  selectedNodeId: string | null;
  hoveredNodeId: string | null;
  loading: boolean;
  setNodes: (nodes: GraphNode[]) => void;
  setEdges: (edges: GraphEdge[]) => void;
  selectNode: (id: string | null) => void;
  hoverNode: (id: string | null) => void;
  setLoading: (loading: boolean) => void;
  clearGraph: () => void;
}

export const useGraphStore = create<GraphState>((set) => ({
  nodes: [],
  edges: [],
  selectedNodeId: null,
  hoveredNodeId: null,
  loading: false,
  setNodes: (nodes) => set({ nodes }),
  setEdges: (edges) => set({ edges }),
  selectNode: (id) => set({ selectedNodeId: id }),
  hoverNode: (id) => set({ hoveredNodeId: id }),
  setLoading: (loading) => set({ loading }),
  clearGraph: () =>
    set({ nodes: [], edges: [], selectedNodeId: null, hoveredNodeId: null }),
}));
