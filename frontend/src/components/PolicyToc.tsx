import { useEffect, useState, useSyncExternalStore, type MouseEvent } from "react";

const WIDE = "(min-width: 1100px)"; // keep in sync with policy.css
const wideQuery = () => (typeof window.matchMedia === "function" ? window.matchMedia(WIDE) : null);
const subscribeWide = (onChange: () => void) => {
  const mq = wideQuery();
  mq?.addEventListener("change", onChange);
  return () => mq?.removeEventListener("change", onChange);
};
const isWide = () => wideQuery()?.matches ?? false;

/** The section being read: the last heading above 30% of the window, or the last one at the page end. */
function currentSection(ids: string[]): string {
  const { scrollHeight } = document.documentElement;
  if (window.scrollY > 0 && window.scrollY + window.innerHeight >= scrollHeight - 2) return ids[ids.length - 1];
  const above = ids.filter(
    (id) => (document.getElementById(id)?.getBoundingClientRect().top ?? Infinity) < window.innerHeight * 0.3,
  );
  return above[above.length - 1] ?? ids[0];
}

/** Section list: a column that stays beside the text on wide screens, a collapsed list above it on narrow ones. */
export function PolicyToc({ sections }: { sections: { id: string; title: string }[] }) {
  const wide = useSyncExternalStore(subscribeWide, isWide);
  const ids = sections.map((s) => s.id).join(" ");
  const [current, setCurrent] = useState(sections[0].id);

  useEffect(() => {
    const mark = () => setCurrent(currentSection(ids.split(" ")));
    mark();
    window.addEventListener("scroll", mark, { passive: true });
    window.addEventListener("resize", mark);
    return () => {
      window.removeEventListener("scroll", mark);
      window.removeEventListener("resize", mark);
    };
  }, [ids]);

  // Closed before the browser follows the link, so the list's height does not throw off the jump.
  const collapse = (e: MouseEvent) => e.currentTarget.closest("details")?.removeAttribute("open");

  const list = (
    <ol>
      {sections.map((s) => (
        <li key={s.id}>
          <a href={`#${s.id}`} aria-current={s.id === current ? "location" : undefined} onClick={collapse}>
            {s.title}
          </a>
        </li>
      ))}
    </ol>
  );
  return (
    <nav className="policy-toc" aria-label="On this page">
      {wide ? (
        <>
          <p>On this page</p>
          {list}
        </>
      ) : (
        <details>
          <summary>On this page</summary>
          {list}
        </details>
      )}
    </nav>
  );
}
