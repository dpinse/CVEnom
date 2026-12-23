import { HIBP_SOURCE, HIBP_URL } from "../lib/credits";
import { ExternalLink } from "../lib/text";

export const isBreachSource = (source: unknown): boolean => source === HIBP_SOURCE;

/** The attribution Have I Been Pwned's licence (CC BY 4.0) asks for, wherever its breaches are shown. */
export function BreachCredit() {
  return (
    <span className="credit">
      Breach data: <ExternalLink href={HIBP_URL}>Have I Been Pwned</ExternalLink>, CC BY 4.0
    </span>
  );
}
