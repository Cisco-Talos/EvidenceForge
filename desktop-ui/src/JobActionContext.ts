import { createContext } from "react";
import type { StudioJob, StudioSnapshot } from "./api";

export const JobActionContext = createContext<{
  jobs: StudioJob[];
  snapshot?: StudioSnapshot;
  removedIds: string[];
  showGeneration?: (id: string) => void;
} | null>(null);
