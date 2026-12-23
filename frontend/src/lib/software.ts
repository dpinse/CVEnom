export interface SoftwareInput {
  vendor: string;
  product: string;
  version: string;
}
export interface ParsedSoftware {
  items: SoftwareInput[];
  /** entries that name nothing CVE records could match */
  ignored: number;
}

const MAX_NAME = 128;
const MAX_VERSION = 64;
/** Package URL types the advisories cover; Linux distribution packages (deb, rpm, apk) are not among them. */
const PURL_TYPES = new Set(["npm", "pypi", "golang", "maven", "nuget", "cargo", "gem", "composer"]);

const usable = (s: SoftwareInput) =>
  s.vendor !== "" &&
  s.product !== "" &&
  s.vendor.length <= MAX_NAME &&
  s.product.length <= MAX_NAME &&
  s.version.length <= MAX_VERSION;

const text = (v: unknown): string => (typeof v === "string" ? v.trim() : "");

function fromCpe(cpe: string, version: string): SoftwareInput | null {
  const p = cpe.split(/(?<!\\):/).map((s) => s.replace(/\\(.)/g, "$1"));
  if (p[0] !== "cpe" || p[1] !== "2.3" || p.length < 6) return null;
  return { vendor: p[3], product: p[4], version: version || (/^[*-]$/.test(p[5]) ? "" : p[5]) };
}

function fromPurl(purl: string, version: string): SoftwareInput | null {
  const m = /^pkg:([a-z]+)\/([^@?#]+)(?:@([^?#]+))?/i.exec(purl);
  if (!m || !PURL_TYPES.has(m[1].toLowerCase())) return null;
  try {
    const name = m[2].split("/").map(decodeURIComponent);
    return {
      vendor: m[1].toLowerCase(),
      product: name.join(m[1].toLowerCase() === "maven" ? ":" : "/"),
      version: version || decodeURIComponent(m[3] ?? ""),
    };
  } catch {
    return null; // malformed percent-encoding
  }
}

function fromCycloneDx(doc: { components?: unknown }): ParsedSoftware {
  const out: ParsedSoftware = { items: [], ignored: 0 };
  const queue: unknown[] = Array.isArray(doc.components) ? [...doc.components] : [];
  for (let i = 0; i < queue.length; i++) {
    const c = queue[i] as Record<string, unknown> | null;
    if (typeof c !== "object" || c === null) continue;
    if (Array.isArray(c.components)) for (const child of c.components) queue.push(child);
    const version = text(c.version);
    const found = fromPurl(text(c.purl), version) ?? fromCpe(text(c.cpe), version);
    if (found && usable(found)) out.items.push(found);
    else out.ignored++;
  }
  return out;
}

/** A CycloneDX JSON file, or lines of "vendor, product, version" (comma, semicolon or tab). */
export function parseSoftware(raw: string): ParsedSoftware {
  const body = raw.replace(/^\uFEFF/, "").trim();
  if (body.startsWith("{")) {
    try {
      return fromCycloneDx(JSON.parse(body) as { components?: unknown });
    } catch {
      return { items: [], ignored: 0 };
    }
  }
  const out: ParsedSoftware = { items: [], ignored: 0 };
  body.split(/\r?\n/).forEach((line, i) => {
    if (!line.trim()) return;
    const [vendor = "", product = "", version = ""] = line.split(/[,;\t]/).map((c) =>
      c
        .trim()
        .replace(/^"(.*)"$/, "$1")
        .trim(),
    );
    if (i === 0 && /^vendor$/i.test(vendor)) return; // a spreadsheet's header row
    const item = { vendor, product, version };
    if (usable(item)) out.items.push(item);
    else out.ignored++;
  });
  return out;
}
