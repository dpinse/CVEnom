import type { CSSProperties } from "react";
import { Link } from "react-router-dom";
import { OUTLOOK_LEVELS, outlookOf } from "../lib/outlook";
import { useSummary } from "../lib/queries";
import { RANGE_LABEL, type RangeKey } from "../lib/range";
import { CHORO_STEPS } from "./geoSummary";

/** Dashboard range -> Threats `added` filter, so each count equals the list its link opens (R6/R19). */
const ADDED: Record<RangeKey, string> = { "24h": "day", "7d": "week", "14d": "14d", "30d": "month" };

export function summaryHrefs(range: RangeKey) {
  const added = ADDED[range];
  return {
    kev: `/threats?status=exploited&added=${added}`,
    due: "/threats?due=7d",
    critical: `/threats?sev=crit&exclude_kev=1&added=${added}`,
    exploits: `/threats?poc=1&added=${added}`,
  };
}

const utcTime = (ms: number) =>
  new Date(ms).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", timeZone: "UTC" }) +
  " UTC · " +
  new Date(ms).toLocaleDateString("en-GB", {
    weekday: "short",
    day: "numeric",
    month: "short",
    year: "numeric",
    timeZone: "UTC",
  });

/**
 * The outlook banner: today's level from the published rule (lib/outlook), the inputs that set it, the four counts
 * (each a link to the Threats list that shows exactly those CVEs), the five-step scale and when the data was fetched.
 */
export function SummaryLine({ range }: { range: RangeKey }) {
  const q = useSummary(range);
  const d = q.data;
  const href = summaryHrefs(range);
  const n = (v: number | undefined) => (d && Number.isFinite(v) ? String(v) : "–");
  const o = d ? outlookOf(d, range) : null;
  return (
    <section
      className="today"
      aria-busy={q.isPending}
      style={o ? ({ "--p": `${CHORO_STEPS[o.step - 1] * 100}%` } as CSSProperties) : undefined}
    >
      <div className="ol-head">
        <span className="ol-chip">{o ? o.level : "–"}</span>
        <div className="ol-title">
          <h1>{o ? `${o.level} outlook, last ${RANGE_LABEL[range]}` : `Outlook, last ${RANGE_LABEL[range]}`}</h1>
          {o && <p className="ol-why">Set by {o.because.join(" and ")}.</p>}
        </div>
        <div className="ol-meta">
          <ol className="ol-scale" aria-label={o ? `Level ${o.step} of 5` : "Outlook scale"}>
            {OUTLOOK_LEVELS.map((l, i) => (
              <li
                key={l}
                aria-current={o?.step === i + 1 ? "step" : undefined}
                style={{ "--p": `${CHORO_STEPS[i] * 100}%` } as CSSProperties}
              >
                {l}
              </li>
            ))}
          </ol>
          {q.dataUpdatedAt > 0 && <span className="ol-time">Updated {utcTime(q.dataUpdatedAt)}</span>}
        </div>
      </div>
      <div className="ol-counts">
        <Link to={href.kev}>
          <b className={d && d.new_kev > 0 ? "hot" : undefined}>{n(d?.new_kev)}</b>
          <span>new KEV listings</span>
          {/* The outlook counts CISA only (lib/outlook); show that share so the headline's number is visible here. */}
          <em className="ol-of">· {n(d?.new_kev_cisa)} from CISA</em>
        </Link>
        <Link to={href.due}>
          <b>{n(d?.kev_due_soon)}</b>
          <span>KEV deadlines this week</span>
        </Link>
        <Link to={href.critical}>
          <b>{n(d?.new_critical)}</b>
          <span>new critical CVEs</span>
        </Link>
        <Link to={href.exploits}>
          <b>{n(d?.public_exploits)}</b>
          <span>public exploits published</span>
        </Link>
      </div>
    </section>
  );
}
