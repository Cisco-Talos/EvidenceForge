import { useEffect, useState } from "react";
import type { StudioApi } from "./api";

/** Fetch a saved resource only when requested. Never show a previous job's data while switching. */
export function useJobRead<T>(api: StudioApi, path?: string, revision?: string) {
  const [attempt, setAttempt] = useState(0);
  const [result, setResult] = useState<{ path: string; data?: T; error?: string }>();
  useEffect(() => {
    let live = true;
    setResult(undefined);
    if (path) void api.request<T>(path)
      .then(data => { if (live) setResult({ path, data }); })
      .catch(reason => { if (live) setResult({ path, error: String(reason) }); });
    return () => { live = false; };
  }, [api, path, attempt, revision]);
  return { ...(result?.path === path ? result : {}), retry: () => setAttempt(n => n + 1) };
}
