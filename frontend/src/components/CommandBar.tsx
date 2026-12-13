import { Link, NavLink, useLocation } from "react-router-dom";
import { useLiveUpdates, type LiveStatus } from "../lib/live";
import { useRange } from "../lib/range";
import { relTime } from "../lib/relTime";
import { useNow } from "../lib/useNow";
import { useTheme } from "../lib/theme";
import { RangeControl } from "./RangeControl";
import { UserMenu } from "./UserMenu";

const STATUS_TEXT: Record<LiveStatus, string> = {
  live: "Live updates: connected",
  reconnecting: "Live updates: reconnecting",
  offline: "Live updates: offline",
};

/** "2026-12-13 21:40 UTC" for the hover title. */
const utcMinute = (iso: string) => `${iso.slice(0, 16).replace("T", " ")} UTC`;

/** The CVEnom mark: a radar scope with a sweep line. */
function Radar() {
  return (
    <svg className="mark" viewBox="0 0 20 20" fill="none" aria-hidden="true">
      <circle cx="10" cy="10" r="8.25" stroke="currentColor" strokeWidth="1.5" />
      <circle cx="10" cy="10" r="4.25" stroke="currentColor" strokeWidth="1.5" opacity=".6" />
      <path d="M10 10 L16.5 4.5" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
      <circle cx="10" cy="10" r="1.5" fill="currentColor" />
    </svg>
  );
}

function LiveStatusReadout() {
  const { status, lastUpdated } = useLiveUpdates();
  const now = useNow(30_000);
  const iso = lastUpdated !== null ? new Date(lastUpdated).toISOString() : null;
  return (
    <div className="readout">
      <span className="sr-only">{STATUS_TEXT[status]}</span>
      {iso !== null && (
        <time className="updated" dateTime={iso} title={utcMinute(iso)}>
          {`Updated ${relTime(iso, now)}`}
        </time>
      )}
      {/* Only when the feed is down, so a stale "updated" time is never read as current. */}
      {status !== "live" && <span aria-hidden="true">{`· ${status}`}</span>}
    </div>
  );
}

function ThemeToggle() {
  const { theme, toggle } = useTheme();
  return (
    <button type="button" className="iconbtn" aria-label="Dark theme" aria-pressed={theme === "dark"} onClick={toggle}>
      <svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true">
        <circle cx="8" cy="8" r="6.25" fill="none" stroke="currentColor" strokeWidth="1.5" />
        <path d="M8 1.75a6.25 6.25 0 0 1 0 12.5z" fill="currentColor" />
      </svg>
    </button>
  );
}

export function CommandBar() {
  const { pathname } = useLocation();
  const { range } = useRange();
  return (
    <header className="command gutter">
      <Link className="brand" to="/">
        <Radar />
        <span className="name">CVEnom</span>
      </Link>
      <nav className="cnav" aria-label="Main">
        <NavLink to={{ pathname: "/", search: `?range=${range}` }} end>
          Dashboard
        </NavLink>
        <NavLink to="/threats">Threats</NavLink>
      </nav>
      <div className="cspacer" />
      {pathname === "/" && <RangeControl />}
      <LiveStatusReadout />
      <ThemeToggle />
      <UserMenu />
    </header>
  );
}
