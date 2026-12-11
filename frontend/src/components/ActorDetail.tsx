import { ApiError } from "../lib/api";
import { useActor } from "../lib/queries";
import { attackGroupUrl } from "../lib/refLinks";
import { relTime } from "../lib/relTime";
import { useSelection } from "../lib/selection";
import { decodeEntities, ExternalLink, LinkRemoved, safeHref, Text } from "../lib/text";
import type { ActorDetail as ActorDetailT } from "../lib/types";
import { useNow } from "../lib/useNow";
import { countryName, isIso2 } from "./geoSummary";

function ActorBody({ a }: { a: ActorDetailT }) {
  const { select } = useSelection();
  const now = useNow();
  const aliases = (a.aliases ?? []).filter((x) => typeof x === "string" && x !== a.name);
  const mitre = a.mitre_id ? attackGroupUrl(a.mitre_id) : null;
  return (
    <>
      <div className="dhdr">
        <div className="chips">
          {a.country && isIso2(a.country) && <span className="chip">{countryName(a.country)}</span>}
          {mitre && (
            <span className="chip">
              <ExternalLink href={mitre} className="dlink">
                MITRE {a.mitre_id}
              </ExternalLink>
            </span>
          )}
          <span className="chip quiet">
            {a.story_count} {a.story_count === 1 ? "story" : "stories"} in 90 days
            {a.last_seen ? ` · last ${relTime(a.last_seen, now)}` : ""}
          </span>
        </div>
      </div>
      {aliases.length > 0 && (
        <div>
          <div className="seclabel">Also known as</div>
          <ul className="prods">
            {aliases.map((x, i) => (
              <li key={`${x}#${i}`} className="chip">
                <Text value={x} />
              </li>
            ))}
          </ul>
        </div>
      )}
      {a.description ? (
        <div>
          <div className="seclabel">About</div>
          <p className="sum isolate">
            <Text value={a.description} />
          </p>
        </div>
      ) : null}
      {a.cves.length > 0 && (
        <div>
          <div className="seclabel">CVEs named alongside</div>
          <div className="chips">
            {a.cves.map((c) => (
              <button
                key={c.cve_id}
                type="button"
                className="chip linked"
                onClick={() => select({ kind: "cve", id: c.cve_id })}
              >
                {c.cve_id}
                {c.kev ? " · KEV" : ""}
                {c.cvss !== null ? ` · ${c.cvss.toFixed(1)}` : ""}
              </button>
            ))}
          </div>
        </div>
      )}
      {a.stories.length > 0 && (
        <div>
          <div className="seclabel">Recent stories</div>
          <ul className="slinks">
            {a.stories.map((s, i) => (
              <li key={`${s.url}-${i}`} className="slink">
                <span className="s">
                  <Text value={s.source} /> · {relTime(s.published, now)}
                </span>
                <div>
                  <button type="button" className="dlink linkbtn" onClick={() => select({ kind: "story", url: s.url })}>
                    <Text value={s.title} />
                  </button>
                </div>
              </li>
            ))}
          </ul>
        </div>
      )}
      {a.refs.length > 0 && (
        <div>
          <div className="seclabel">References</div>
          <ul className="refs">
            {a.refs.map((r, i) => {
              const safe = safeHref(decodeEntities(r));
              return (
                <li key={`${r}#${i}`} className="ref">
                  {safe ? (
                    <ExternalLink href={safe} className="dlink">
                      {new URL(safe).hostname}
                    </ExternalLink>
                  ) : (
                    <LinkRemoved />
                  )}
                </li>
              );
            })}
          </ul>
        </div>
      )}
      <p className="dmuted">Actor catalog: MISP galaxy (CC0)</p>
    </>
  );
}

/** Fetches the actor and renders loading, 404, error-with-retry, or the detail. */
export function ActorDetailView({ id }: { id: string }) {
  const q = useActor(id);
  if (q.isError) {
    if (q.error instanceof ApiError && q.error.status === 404) {
      return (
        <div className="dnote" role="alert">
          <p className="sum">Actor not found</p>
        </div>
      );
    }
    return (
      <div className="dnote" role="alert">
        <p className="sum">Couldn&apos;t load this actor.</p>
        <button type="button" className="chip linked" onClick={() => void q.refetch()}>
          Retry
        </button>
      </div>
    );
  }
  if (!q.data) return <div className="dskeleton" role="status" aria-busy="true" aria-label="Loading actor" />;
  return <ActorBody a={q.data} />;
}

/** The drawer heading: the actor's name once loaded (shares the detail query's cache). */
export function ActorHeading({ id }: { id: string }) {
  const q = useActor(id);
  return q.data ? <Text value={q.data.name} /> : <>Threat actor</>;
}
