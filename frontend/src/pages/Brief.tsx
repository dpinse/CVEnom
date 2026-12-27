import { useMutation, useQueryClient } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import { BreachCredit } from "../components/BreachCredit";
import { commonError } from "../components/formParts";
import { Loading } from "../components/guards";
import { severityOf } from "../components/LaneRow";
import { SelectField } from "../components/Picker";
import { api } from "../lib/api";
import { qk, useBrief, useBriefEmail } from "../lib/queries";
import { relTime } from "../lib/relTime";
import { Text } from "../lib/text";
import type { BriefEmail, BriefItem, BriefReason, BriefSection } from "../lib/types";
import { useAuth } from "../lib/useAuth";
import { useNow } from "../lib/useNow";

const DAY = new Intl.DateTimeFormat("en-GB", { weekday: "short", day: "numeric", month: "short", timeZone: "UTC" });
const STAMP = new Intl.DateTimeFormat("en-GB", {
  weekday: "short",
  day: "numeric",
  month: "short",
  hour: "2-digit",
  minute: "2-digit",
  timeZone: "UTC",
});

function reasonText(r: BriefReason, item: BriefItem): string {
  if (r.kind === "kev_added") return `Added to ${r.source}`;
  if (r.kind === "poc_published") return `Public exploit published (${r.source})`;
  if (r.kind === "epss_crossed") return "Exploitation now rated likely (EPSS)";
  if (r.kind === "patched") return "Fix now available";
  return `Rated ${item.cvss?.toFixed(1) ?? "high"} (CVSS)`;
}

/** The change that put the row here, one clause per kind (two KEV catalogues are one change). */
function Why({ item, now }: { item: BriefItem; now: Date }) {
  const kinds = item.reasons.filter((r, i, all) => all.findIndex((x) => x.kind === r.kind) === i);
  return (
    <span className="brief-why">
      {kinds.map((r, i) => (
        <span key={r.kind}>
          {i > 0 && " · "}
          <span className={r.kind === "kev_added" ? "hot" : undefined}>{reasonText(r, item)}</span>
          {/* KEV lists by day: a clock time would be invented */}
          {r.kind !== "kev_added" && ` ${relTime(r.at, now)}`}
        </span>
      ))}
      {[
        item.follows.length > 0 && `You follow ${item.follows.join(", ")}`,
        item.runs.length > 0 && `You run ${item.runs.join(", ")}`,
      ]
        .filter(Boolean)
        .map((t, i) => (
          <span key={i}>
            {(kinds.length > 0 || i > 0) && " · "}
            {t}
          </span>
        ))}
    </span>
  );
}

function Row({ item, now, due }: { item: BriefItem; now: Date; due?: boolean }) {
  return (
    <li>
      <Link className="brief-row" to={`/threats/${item.cve_id}`} data-testid="brief-row">
        <span className="brief-score" data-sev={item.cvss === null ? "none" : severityOf(item.cvss)}>
          <span className="sr-only">CVSS </span>
          {item.cvss === null ? "–" : item.cvss.toFixed(1)}
        </span>
        <span className="brief-top">
          {item.product && <Text as="span" value={item.product} />}
          <span className="mono">{item.cve_id}</span>
        </span>
        <Text className="brief-sum" value={item.summary} />
        {due && item.kev_due ? (
          <span className="brief-why">Patch by {DAY.format(new Date(`${item.kev_due}T00:00:00Z`))}</span>
        ) : (
          <Why item={item} now={now} />
        )}
      </Link>
    </li>
  );
}

function Section({
  title,
  section,
  now,
  more,
  empty,
  due,
}: {
  title: string;
  section: BriefSection;
  now: Date;
  more: { to: string; label: string };
  empty: ReactNode;
  due?: boolean;
}) {
  const hidden = section.total - section.items.length;
  return (
    <section className="brief-sec">
      <header>
        <h2>{title}</h2>
        <span className="n">{hidden > 0 ? `${section.items.length} of ${section.total}` : section.total}</span>
        <Link to={more.to}>{more.label}</Link>
      </header>
      {section.items.length === 0 ? (
        <p className="sempty">{empty}</p>
      ) : (
        <ul className="brief-list">
          {section.items.map((it) => (
            <Row key={it.cve_id} item={it} now={now} due={due} />
          ))}
        </ul>
      )}
    </section>
  );
}

/** To the story page: every article about the incident and its timeline. */
function StoryLink({ url, children }: { url: string; children: ReactNode }) {
  return (
    <Link className="brief-story" to={`/story?${new URLSearchParams({ url })}`}>
      {children}
    </Link>
  );
}

const OFF = "off";
const HOURS = [
  { value: OFF, label: "Email: off" },
  ...Array.from({ length: 24 }, (_, h) => ({ value: String(h), label: `Email at ${String(h).padStart(2, "0")}:00` })),
];

/** The morning email: one choice, in the time zone of the browser that makes it. */
function EmailTime() {
  const qc = useQueryClient();
  const { data } = useBriefEmail(true);
  const save = useMutation({
    mutationFn: (hour: number | null) =>
      api<BriefEmail>("/brief/email", {
        method: "PUT",
        body: { hour, tz: Intl.DateTimeFormat().resolvedOptions().timeZone },
      }),
    onSuccess: (d) => qc.setQueryData(qk.briefEmail(), d),
  });
  if (!data) return null;
  // Still offered while on, so it can be turned off after the server lost its mail settings.
  if (!data.available && data.hour === null) return null;
  return (
    <div className="brief-email">
      <SelectField
        label="Email me the brief"
        value={data.hour === null ? OFF : String(data.hour)}
        options={HOURS}
        onChange={(v) => save.mutate(v === OFF ? null : Number(v))}
      />
      {data.hour !== null && (
        <span className="tsub">
          {data.available
            ? `Every day, ${data.tz.replaceAll("_", " ")} time`
            : "This server can't send email right now"}
        </span>
      )}
      <span className="form-errors" aria-live="assertive">
        {save.isError && commonError(save.error)}
      </span>
    </div>
  );
}

/** What changed since the user last marked the brief as read: their vendors first, then what everyone should know. */
export default function Brief() {
  const { user } = useAuth();
  const qc = useQueryClient();
  const now = useNow();
  const { data, error } = useBrief();
  const seen = useMutation({
    mutationFn: (until: string) => api("/brief/seen", { method: "POST", body: { until } }),
    onSuccess: () => qc.invalidateQueries({ queryKey: qk.brief() }),
  });

  if (!data) {
    if (!error) return <Loading />;
    return (
      <section className="page gutter">
        <h1>Daily brief</h1>
        <p role="alert">Could not load the brief. Try again shortly.</p>
      </section>
    );
  }
  const kev = "/threats?status=exploited&added=week";
  return (
    <section className="page gutter brief">
      <div className="brief-head">
        <div>
          <h1>Daily brief</h1>
          <p className="tsub">
            What changed since <time dateTime={data.since}>{STAMP.format(new Date(data.since))} UTC</time>
          </p>
        </div>
        {user && (
          <div className="brief-actions">
            <EmailTime />
            <button
              type="button"
              className="btn"
              disabled={seen.isPending}
              onClick={() => seen.mutate(data.generated_at)}
            >
              Mark as read
            </button>
          </div>
        )}
      </div>
      <div className="form-errors" aria-live="assertive">
        {seen.isError && <p>{commonError(seen.error)}</p>}
      </div>
      {data.followed.total > 0 && (
        <Section
          title="CVEs you follow"
          section={data.followed}
          now={now}
          more={{ to: "/watchlist", label: "Your watchlist" }}
          empty=""
        />
      )}
      {data.watching > 0 ? (
        <Section
          title="Your vendors and software"
          section={data.vendors}
          now={now}
          more={{ to: "/threats?mine=1", label: "All their CVEs" }}
          empty="Nothing new for the vendors you follow or the software you run."
        />
      ) : (
        <section className="brief-sec">
          <header>
            <h2>Your vendors and software</h2>
          </header>
          <p className="sempty">
            {user ? (
              <>
                <Link to="/watchlist">Follow the vendors you use</Link> and their changes come first here.
              </>
            ) : (
              "Sign in to follow the vendors you use and see their changes first."
            )}
          </p>
        </section>
      )}
      {data.breaches.length > 0 && (
        <section className="brief-sec">
          <header>
            <h2>Data breaches at your vendors</h2>
            <span className="n">{data.breaches.length}</span>
            <Link to="/threats?tab=breaches">All breaches</Link>
          </header>
          <ul className="brief-list">
            {data.breaches.map((s) => (
              <li key={s.url}>
                <StoryLink url={s.url}>
                  <Text value={s.title} />
                  <small>Added {relTime(s.published, now)}</small>
                </StoryLink>
              </li>
            ))}
          </ul>
          <BreachCredit />
        </section>
      )}
      <Section
        title="Newly exploited"
        section={data.exploited}
        now={now}
        more={{ to: kev, label: "Past week" }}
        empty="No other new exploited vulnerabilities."
      />
      <Section
        title="New public exploits"
        section={data.exploits}
        now={now}
        more={{ to: "/threats?poc=1&added=week", label: "Past week" }}
        empty="No other new public exploits."
      />
      <Section
        title="Patch deadlines this week"
        section={data.due}
        now={now}
        more={{ to: "/threats?due=7d", label: "All deadlines" }}
        empty="No KEV deadlines in the next 7 days."
        due
      />
      <section className="brief-sec">
        <header>
          <h2>In the news</h2>
          <Link to="/threats?tab=news">All news</Link>
        </header>
        {data.stories.length === 0 ? (
          <p className="sempty">No new stories.</p>
        ) : (
          <ul className="brief-list">
            {data.stories.map((s) => (
              <li key={s.url}>
                <StoryLink url={s.url}>
                  <Text value={s.title} />
                  <small>
                    <Text value={s.source} /> · {relTime(s.published, now)}
                    {s.coverage > 1 && ` · ${s.coverage} articles`}
                  </small>
                </StoryLink>
              </li>
            ))}
          </ul>
        )}
      </section>
    </section>
  );
}
