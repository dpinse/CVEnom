import { useRef } from "react";
import { Link } from "react-router-dom";
import { followCveError, useFollowCve } from "../lib/follow";
import { useFollowedCves } from "../lib/queries";
import { Text } from "../lib/text";
import { SEV_NAME, severityOf } from "./LaneRow";
import { dayOf } from "./threat/format";

/** The single CVEs the user follows from their threat pages. */
export function FollowedCves() {
  const list = useFollowedCves(true);
  const unfollow = useFollowCve();
  const headRef = useRef<HTMLHeadingElement>(null);
  return (
    <section className="followed">
      <h2 ref={headRef} tabIndex={-1}>
        CVEs you follow
      </h2>
      <p className="tsub">
        To add one, press Follow on its page. Your daily brief tells you when it is exploited, or gets a public exploit
        or a fix.
      </p>
      <div className="form-errors" aria-live="assertive">
        {unfollow.isError && <p>{followCveError(unfollow.error)}</p>}
      </div>
      <p className="sr-only" role="status">
        {unfollow.isSuccess && `Unfollowed ${unfollow.variables.id}`}
      </p>
      {list.isError && <p className="sempty">Could not load the CVEs you follow.</p>}
      {list.data?.length === 0 && <p className="sempty">You are not following any CVEs yet.</p>}
      {!!list.data?.length && (
        <div className="stable-wrap">
          <table className="stable watch">
            <thead>
              <tr>
                <th scope="col">CVE</th>
                <th scope="col">Severity</th>
                <th scope="col">Status</th>
                <th scope="col">Fix</th>
                <th scope="col">Patch by</th>
                <th scope="col">
                  <span className="sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {list.data.map((c) => (
                <tr key={c.cve_id}>
                  <th scope="row">
                    <Link className="sid" to={`/threats/${c.cve_id}`}>
                      {c.cve_id}
                    </Link>
                    <Text className="followed-what" value={c.product ?? c.summary} />
                  </th>
                  <td data-label="Severity">
                    {c.cvss === null ? "Unscored" : `${c.cvss.toFixed(1)} ${SEV_NAME[severityOf(c.cvss)]}`}
                  </td>
                  <td data-label="Status">
                    {c.kev ? "Exploited" : c.poc_badge ? "Public exploit" : "Not known to be exploited"}
                  </td>
                  <td data-label="Fix">
                    {c.patch_available === null ? "Unknown" : c.patch_available ? "Available" : "None yet"}
                  </td>
                  <td data-label="Patch by">{dayOf(c.kev_due) || "–"}</td>
                  <td>
                    <button
                      type="button"
                      className="btn"
                      disabled={unfollow.isPending}
                      aria-label={`Unfollow ${c.cve_id}`}
                      onClick={() =>
                        // the pressed button is gone afterwards
                        unfollow.mutate({ id: c.cve_id, follow: false }, { onSuccess: () => headRef.current?.focus() })
                      }
                    >
                      Unfollow
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
