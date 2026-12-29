/** The public policy pages, in footer order. Each is served at `/<key>`. */
export const POLICIES = [
  { key: "privacy", title: "Privacy policy" },
  { key: "terms", title: "Terms of service" },
  { key: "accessibility", title: "Accessibility" },
  { key: "security", title: "Report a security problem" },
] as const;

export type PolicyKey = (typeof POLICIES)[number]["key"];
