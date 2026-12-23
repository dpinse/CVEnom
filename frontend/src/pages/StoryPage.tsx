import { Link, useSearchParams } from "react-router-dom";
import { BreachCredit, isBreachSource } from "../components/BreachCredit";
import { Loading } from "../components/guards";
import { severityOf } from "../components/LaneRow";
import { isRansomwareSource, RansomwareCredit } from "../components/RansomwareCredit";
import { ApiError } from "../lib/api";
import { useCoverage } from "../lib/queries";
import { ExternalLink, safeHref, Text } from "../lib/text";
import type { CoverageEvent, StoryItem } from "../lib/types";

const WHEN = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", timeZone: "UTC" });
const EVENT_TEXT: Record<CoverageEvent["kind"], string> = {
  published: "published",
  poc_published: "has a public exploit",
  kev_added: "added to the known exploited list",
};

type Entry = { at: string; event: CoverageEvent } | { at: string; story: StoryItem };

/** One incident: every article about it and what happened to its CVEs, oldest first. */
export default function StoryPage() {
  const [sp] = useSearchParams();
  const url = safeHref(sp.get("url") ?? "");
  const { data, error } = useCoverage(url ?? undefined);

  if (!data) {
    if (url !== null && !error) return <Loading />;
    const gone = url === null || (error instanceof ApiError && error.status === 404);
    return (
      <section className="page gutter">
        <h1>Story</h1>
        <p role="alert">
          {gone ? "Story not found (it may have been removed)." : "Could not load this story. Try again shortly."}
        </p>
      </section>
    );
  }
  const { story, articles, cves, events } = data;
  const all = [story, ...articles];
  const sources = new Set(all.map((s) => s.source)).size;
  const entries: Entry[] = [
    ...events.map((event) => ({ at: event.at, event })),
    ...all.map((s) => ({ at: s.published, story: s })),
  ].sort((a, b) => Date.parse(a.at) - Date.parse(b.at));
  return (
    <section className="page gutter brief">
      <div>
        <h1>
          <Text value={story.title} />
        </h1>
        <p className="tsub">
          {all.length === 1 ? "1 article" : `${all.length} articles`} from{" "}
          {sources === 1 ? "1 source" : `${sources} sources`}
        </p>
        {story.summary && <Text as="p" className="story-lead" value={story.summary} />}
        {all.some((s) => isBreachSource(s.source)) && <BreachCredit />}
        {isRansomwareSource(story.source) && <RansomwareCredit />}
      </div>
      {cves.length > 0 && (
        <section className="brief-sec">
          <header>
            <h2>Vulnerabilities</h2>
          </header>
          <ul className="brief-list">
            {cves.map((c) => (
              <li key={c.cve_id}>
                <Link className="brief-row" to={`/threats/${c.cve_id}`}>
                  <span className="brief-score" data-sev={c.cvss === null ? "none" : severityOf(c.cvss)}>
                    <span className="sr-only">CVSS </span>
                    {c.cvss === null ? "–" : c.cvss.toFixed(1)}
                  </span>
                  <span className="brief-top">
                    {c.product && <Text as="span" value={c.product} />}
                    <span className="mono">{c.cve_id}</span>
                  </span>
                  {c.kev && (
                    <span className="brief-why">
                      <span className="hot">Known to be exploited</span>
                    </span>
                  )}
                </Link>
              </li>
            ))}
          </ul>
        </section>
      )}
      <section className="brief-sec">
        <header>
          <h2>Timeline</h2>
        </header>
        <ol className="brief-list story-tl">
          {entries.map((e, i) => (
            <li key={`${e.at}#${i}`} data-event={"event" in e || undefined}>
              <time dateTime={e.at}>{WHEN.format(new Date(e.at))}</time>
              {"event" in e ? (
                <span>
                  <span className="mono">{e.event.cve_id}</span> {EVENT_TEXT[e.event.kind]}
                </span>
              ) : (
                <span>
                  <ExternalLink href={e.story.url}>
                    <Text value={e.story.title} />
                  </ExternalLink>
                  <small>
                    <Text value={e.story.source} />
                  </small>
                </span>
              )}
            </li>
          ))}
        </ol>
      </section>
    </section>
  );
}
