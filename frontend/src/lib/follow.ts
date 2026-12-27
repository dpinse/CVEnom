import { useMutation, useQueryClient } from "@tanstack/react-query";
import { commonError } from "../components/formParts";
import { ApiError, api } from "./api";

/** Follow or unfollow one CVE; both are safe to repeat. */
export function useFollowCve() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, follow }: { id: string; follow: boolean }) =>
      api(`/watchlist/cves/${id}`, { method: follow ? "PUT" : "DELETE" }),
    onSuccess: () => Promise.all(["watchlist", "brief"].map((root) => qc.invalidateQueries({ queryKey: [root] }))),
  });
}

export function followCveError(e: unknown): string {
  if (e instanceof ApiError && e.code === "watchlist_full")
    return "You follow the most CVEs allowed. Unfollow one on your watchlist first.";
  return commonError(e);
}
