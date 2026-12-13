import { CVE_ID_RE } from "./selection";

/** Reference-link prefixes. Each is one complete string literal (see the allow-list in project.test.ts). */
export const NVD_DETAIL = "https://nvd.nist.gov/vuln/detail/";
export const KEV_CATALOG = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=";
export const CVE_ORG = "https://www.cve.org/CVERecord?id=";
export const CWE_DEF = "https://cwe.mitre.org/data/definitions/";
export const ATTACK_GROUP = "https://attack.mitre.org/groups/";
export const POC_IN_GITHUB = "https://github.com/nomi-sec/PoC-in-GitHub/blob/master/";

const build = (prefix: string, id: string): string | null => (CVE_ID_RE.test(id) ? prefix + id : null);

export const nvdUrl = (id: string): string | null => build(NVD_DETAIL, id);
export const kevUrl = (id: string): string | null => build(KEV_CATALOG, id);
export const cveOrgUrl = (id: string): string | null => build(CVE_ORG, id);

/** PoC-in-GitHub's full repo list for the CVE (CVEnom stores at most 10 per source). */
export function pocInGithubUrl(id: string): string | null {
  return CVE_ID_RE.test(id) ? `${POC_IN_GITHUB}${id.slice(4, 8)}/${id}.json` : null;
}

/** `CWE-79` -> its MITRE definition page; anything else (NVD-CWE-Other, ...) -> null. */
export function cweUrl(cwe: string): string | null {
  const m = /^CWE-(\d{1,6})$/.exec(cwe);
  return m ? `${CWE_DEF}${m[1]}.html` : null;
}

/** `G0007` -> its MITRE ATT&CK group page; anything else -> null. */
export function attackGroupUrl(id: string): string | null {
  return /^G\d{4}$/.test(id) ? `${ATTACK_GROUP}${id}/` : null;
}
