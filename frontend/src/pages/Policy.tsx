import { useEffect, type ReactNode } from "react";
import { PolicyToc } from "../components/PolicyToc";
import { Link } from "react-router-dom";
import { POLICIES, type PolicyKey } from "../lib/policies";
import { useHealth } from "../lib/queries";

interface Section {
  id: string;
  title: string;
  body: ReactNode;
}

/** `contact` reads as the object of "contact …": the address, or the administrator when none is set. */
const SECTIONS: Record<PolicyKey, (contact: ReactNode, operator: string) => Section[]> = {
  privacy: (contact, operator) => [
    {
      id: "short",
      title: "The short version",
      body: (
        <ul>
          <li>No ads, no analytics and no tracking cookies. Nothing is sold or shared for marketing.</li>
          <li>You can read the public parts of the site without an account.</li>
          <li>If you have an account, we store what it needs to work: your email, your sign-ins and your lists.</li>
          <li>Pages load their scripts, fonts and map from this site, not from other companies.</li>
        </ul>
      ),
    },
    {
      id: "collected",
      title: "What is collected and why",
      body: (
        <>
          <p>This site is run by {operator}, who decides how the information below is used.</p>
          <h3>When you open a page</h3>
          <p>
            Server logs record your IP address, the time and the address requested, which includes search terms in it.
            They may also record your browser. We use them to run the site, fix faults and stop attacks. Your IP address
            is also counted for up to 15 minutes to limit how many requests one visitor can make.
          </p>
          <h3>When you have an account</h3>
          <ul>
            <li>Your email address, your role and when the account was created.</li>
            <li>A one-way hash of your password, your encrypted two-factor secret and hashed recovery codes.</li>
            <li>For each sign-in: the IP address, the browser and the times it was created and last used.</li>
            <li>
              The vendors, products, software versions and CVEs you add to your watchlist. Other users of the site
              cannot see them.
            </li>
            <li>Your email choices: the daily brief hour, your time zone and whether you want vendor alerts.</li>
          </ul>
          <h3>When you are invited or added to an alert</h3>
          <p>An administrator can enter your email address to invite you or to send you alerts about CVEs.</p>
          <h3>When you contact us</h3>
          <p>We keep your message and address so we can reply.</p>
        </>
      ),
    },
    {
      id: "storage",
      title: "Cookies and storage on your device",
      body: (
        <>
          <p>All of these are needed for sign-in or remember a choice you made, so there is no cookie banner.</p>
          <ul>
            <li>
              <code>cvenom_refresh</code>: a cookie that keeps you signed in, for up to 30 days. Set only when you sign
              in.
            </li>
            <li>
              <code>cvenom-theme</code>, <code>cvenom.range</code> and <code>cvenom.mapMode</code>: local storage for
              the light or dark theme, the time range and the map view. They stay until you clear them.
            </li>
            <li>
              <code>cvenom-alert-dismissed</code>: session storage for the last alert you closed. It goes when you close
              the tab.
            </li>
          </ul>
          <p>
            If this site is served through a protection service such as Cloudflare, it may set its own security cookies.
          </p>
        </>
      ),
    },
    {
      id: "recipients",
      title: "Who receives information",
      body: (
        <>
          <ul>
            <li>The companies that host this site and carry its traffic, which can include Cloudflare.</li>
            <li>The email provider that delivers invitations, briefs and alerts, if email is turned on.</li>
            <li>Authorities, when the law requires it.</li>
          </ul>
          <p>
            The threat feeds this site reads are not told who you are or what you look up. Links to other sites send
            nothing until you follow them.
          </p>
        </>
      ),
    },
    {
      id: "retention",
      title: "How long it is kept",
      body: (
        <>
          <ul>
            <li>Account details and watchlists: until you remove them or the account is deleted.</li>
            <li>Sign-in records: 7 days after the session ends or expires.</li>
            <li>Invitations: 7 days after they expire, or 30 days after they are used.</li>
            <li>Addresses in alert rules: until an administrator removes them or the account with that address is deleted.</li>
            <li>Records of alert emails sent: 90 days, or until the address is removed from the alert rule.</li>
            <li>Server logs: until newer entries replace them. They are limited by size, not by date.</li>
            <li>Messages you send us: until they are no longer needed, or you ask us to delete them.</li>
          </ul>
          <p>
            Backups can hold older copies until they are replaced. Hosting providers keep their own logs on their own
            schedule.
          </p>
        </>
      ),
    },
    {
      id: "choices",
      title: "Your choices",
      body: (
        <>
          <p>
            You can turn off emails, edit your watchlist, end your sessions and, under Settings, delete your account at
            any time. You can also ask what we hold about you, get a copy, correct it or have it deleted.
          </p>
          <p>
            Contact {contact} from the address on your account. We aim to answer within 30 days. You may also have the
            right to complain to your local privacy authority.
          </p>
        </>
      ),
    },
    {
      id: "children",
      title: "Children",
      body: (
        <p>
          This site is a work tool and is not aimed at children under 13. If a child has sent us information, contact us
          and we will delete it.
        </p>
      ),
    },
    {
      id: "security",
      title: "Security",
      body: (
        <p>
          Every account needs two-factor sign-in, and the site asks browsers to use HTTPS. No system is perfectly safe.
          If you find a weakness, please <Link to="/security">report it</Link>.
        </p>
      ),
    },
    {
      id: "changes",
      title: "Changes to this page",
      body: <p>When this policy changes, we update this page and the date at the top.</p>,
    },
    { id: "contact", title: "Contact", body: <p>For privacy questions, contact {contact}.</p> },
  ],

  terms: (contact, operator) => [
    {
      id: "using",
      title: "Using the site",
      body: (
        <>
          <p>This site is run by {operator}. By using it, you agree to these terms. Please do not:</p>
          <ul>
            <li>use it to break the law or to attack systems you have no permission to test;</li>
            <li>overload it, or get around its rate limits;</li>
            <li>try to reach accounts or data that are not yours;</li>
            <li>pretend to be someone else.</li>
          </ul>
          <p>
            Security research on the site itself is welcome under the rules on{" "}
            <Link to="/security">Report a security problem</Link>.
          </p>
        </>
      ),
    },
    {
      id: "accounts",
      title: "Accounts",
      body: (
        <p>
          Accounts are by invitation. Keep your password, authenticator app and recovery codes to yourself, and tell us
          if you think someone else has used your account. We may turn off an account that breaks these terms or puts
          the site at risk.
        </p>
      ),
    },
    {
      id: "data",
      title: "Threat data and alerts",
      body: (
        <>
          <p>
            CVEnom gathers vulnerability, exploitation and news data from outside sources. That data can be late,
            incomplete or wrong, and an alert or email may not arrive.
          </p>
          <ul>
            <li>Check the vendor’s own advisory before you patch, or decide not to.</li>
            <li>A CVE that is missing here, or not marked as exploited, is not proof that you are safe.</li>
            <li>Do not make this site your only source of warnings.</li>
            <li>Indicators and exploit links can lead to harmful content. Handle them with care.</li>
            <li>A ransomware listing repeats a claim made by criminals. It does not prove a breach happened.</li>
          </ul>
        </>
      ),
    },
    {
      id: "licenses",
      title: "Content and licenses",
      body: (
        <>
          <p>
            Data from outside sources belongs to those sources and stays under their terms. Check them before you
            republish it. Product and company names belong to their owners and do not mean they endorse this site.
          </p>
          <p>The CVEnom software is licensed under the GNU Affero General Public License, version 3.</p>
          <p>If something here should be corrected or removed, contact {contact}.</p>
        </>
      ),
    },
    {
      id: "links",
      title: "Other sites",
      body: <p>Links lead to sites we do not control. Their own terms and privacy policies apply there.</p>,
    },
    {
      id: "responsibility",
      title: "Responsibility",
      body: (
        <p>
          The site is provided as is, with no promise that it will always be available or correct. As far as the law
          allows, we are not liable for loss that comes from using it or relying on it. Nothing here removes rights that
          the law says you keep.
        </p>
      ),
    },
    {
      id: "changes",
      title: "Changes",
      body: <p>We may update these terms. The date at the top changes, and the new terms apply from that date.</p>,
    },
    { id: "contact", title: "Contact", body: <p>For questions about these terms, contact {contact}.</p> },
  ],

  accessibility: (contact) => [
    {
      id: "goal",
      title: "The goal",
      body: (
        <>
          <p>
            We want everyone to be able to use CVEnom. The goal is to meet the Web Content Accessibility Guidelines
            (WCAG) 2.2 at level AA.
          </p>
          <p>
            Main pages are checked with automated tools. Severity is always shown in words or numbers as well as color,
            and animation stops when your device asks for reduced motion. There has been no independent audit, so this
            is a goal and not a certification.
          </p>
        </>
      ),
    },
    {
      id: "limits",
      title: "Known limits",
      body: (
        <ul>
          <li>The map is visual. The list of top countries beside it gives the main figures as text.</li>
          <li>The site needs JavaScript.</li>
          <li>On small screens, wide tables scroll sideways.</li>
          <li>Descriptions and headlines come from outside sources, so their wording can be hard to read.</li>
          <li>Linked advisories and articles are on other sites, which may be less accessible.</li>
        </ul>
      ),
    },
    {
      id: "report",
      title: "Report a problem",
      body: (
        <p>
          Contact {contact} with the page, what went wrong, and the device or assistive tool you use. We aim to reply
          within a week. If a fix takes longer, we will try to get you the information another way.
        </p>
      ),
    },
  ],

  security: (contact) => [
    {
      id: "report",
      title: "Report a problem",
      body: (
        <>
          <p>If you find a security problem in this site, contact {contact}. Please include:</p>
          <ul>
            <li>the page or address affected;</li>
            <li>the steps to repeat it;</li>
            <li>what an attacker could do with it.</li>
          </ul>
          <p>Do not include other people’s personal data.</p>
        </>
      ),
    },
    {
      id: "rules",
      title: "Ground rules",
      body: (
        <>
          <p>If you act in good faith and follow these rules, we will not take legal action against you.</p>
          <ul>
            <li>Test only this site. Its hosting, email and data providers have rules of their own.</li>
            <li>No denial of service, heavy scanning, spam or tricking people.</li>
            <li>Use only accounts that are yours.</li>
            <li>If you reach someone else’s data, stop, tell us, and do not keep or share it.</li>
            <li>Give us about 90 days to fix the problem before you publish it.</li>
          </ul>
        </>
      ),
    },
    {
      id: "next",
      title: "What happens next",
      body: (
        <p>
          We aim to reply within a week, tell you whether we could repeat the problem, and let you know when it is
          fixed. There is no paid bug bounty. If you would like credit, tell us how you want to be named.
        </p>
      ),
    },
  ],
};

export default function Policy({ page }: { page: PolicyKey }) {
  const { data } = useHealth();
  const { title } = POLICIES.find((p) => p.key === page)!;
  const email = data?.contact_email;
  const contact = email ? <a href={`mailto:${email}`}>{email}</a> : "the site administrator";
  const sections = SECTIONS[page](contact, data?.operator_name || "its administrator");

  // The footer links here from the bottom of a page, and the router keeps the scroll position.
  useEffect(() => {
    const target = document.getElementById(window.location.hash.slice(1));
    if (target) target.scrollIntoView();
    else window.scrollTo(0, 0);
    const before = document.title;
    document.title = `${title} | CVEnom`;
    return () => {
      document.title = before;
    };
  }, [title]);

  return (
    <article className="page gutter policy">
      <h1>{title}</h1>
      <p className="policy-date">
        In effect since <time dateTime="2026-12-29">December 29, 2026</time>
      </p>
      <div className="policy-cols">
        <PolicyToc key={page} sections={sections} />
        <div className="policy-text">
          {sections.map((s) => (
            <section key={s.id} aria-labelledby={s.id}>
              <h2 id={s.id}>{s.title}</h2>
              {s.body}
            </section>
          ))}
        </div>
      </div>
    </article>
  );
}
