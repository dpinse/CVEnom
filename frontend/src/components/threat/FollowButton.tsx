import { followCveError, useFollowCve } from "../../lib/follow";
import { useFollowedCves } from "../../lib/queries";
import { useAuth } from "../../lib/useAuth";

/** Signed-in only: changes to a followed CVE come first in the daily brief. */
export function FollowButton({ cveId }: { cveId: string }) {
  const { user } = useAuth();
  const { data } = useFollowedCves(!!user);
  const save = useFollowCve();
  if (!user || !data) return null;
  const following = data.some((c) => c.cve_id === cveId);
  return (
    <>
      <button
        type="button"
        className="btn"
        disabled={save.isPending}
        title={following ? undefined : "Show its changes in your daily brief"}
        onClick={() => save.mutate({ id: cveId, follow: !following })}
      >
        {following ? "Unfollow" : "Follow"}
      </button>
      <span className="form-errors" aria-live="assertive">
        {save.isError && followCveError(save.error)}
      </span>
    </>
  );
}
