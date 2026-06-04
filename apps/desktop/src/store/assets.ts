import { create } from "zustand";

export interface Asset {
  asset_id: string;
  hostname: string;
  ip_addresses: string[];
  os_type: string;
  os_version?: string;
  trust_score: number;
  criticality_tier: number;
  is_internet_facing: boolean;
  last_seen: string;
}

export interface Identity {
  identity_id: string;
  principal_name: string;
  principal_type: string;
  privilege_groups: string[];
  is_service_account: boolean;
  is_privileged: boolean;
  mfa_status: string;
  risk_score: number;
  last_authenticated?: string;
}

interface AssetsState {
  assets: Asset[];
  identities: Identity[];
  loading: boolean;
  setAssets: (assets: Asset[]) => void;
  setIdentities: (identities: Identity[]) => void;
  setLoading: (loading: boolean) => void;
}

export const useAssetsStore = create<AssetsState>((set) => ({
  assets: [],
  identities: [],
  loading: false,
  setAssets: (assets) => set({ assets }),
  setIdentities: (identities) => set({ identities }),
  setLoading: (loading) => set({ loading }),
}));
