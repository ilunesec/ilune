import type { ReactNode } from "react";

import awsDark from "@/logos/amazon-web-services-dark.svg";
import awsLight from "@/logos/amazon-web-services-light.svg";
import delinea from "@/logos/delinea.svg";
import githubDark from "@/logos/github-dark.svg";
import githubLight from "@/logos/github-light.svg";
import gitlab from "@/logos/gitlab.svg";
import googleCloud from "@/logos/google-cloud.svg";
import google from "@/logos/google.svg";
import kubernetes from "@/logos/kubernetes.svg";
import microsoftAzure from "@/logos/microsoft-azure.svg";
import microsoftEntraId from "@/logos/microsoft-entra-id.svg";
import okta from "@/logos/okta.svg";
import openid from "@/logos/openid.svg";
import vaultDark from "@/logos/vault-dark.svg";
import vaultLight from "@/logos/vault-light.svg";

/** `dark` is a second file for the dark theme, if the owner has one. */
interface Logo {
  light: string;
  dark?: string;
  /** For a black logo with no dark-theme file. The dark theme shows it in white. */
  invertInDark?: boolean;
}

interface Mark {
  /** Without a logo, the integration shows Ilune's neutral mark. */
  logo?: Logo;
  /** Ilune's own mark for the integration, unless a drawing below replaces it. */
  monogram: string;
}

/**
 * Every integration's mark, in one place. src/logos/SOURCES.txt says where each logo came from
 * and its licence: theSVG, or Wikimedia Commons for Entra ID. Removing a `logo` switches that
 * integration to Ilune's neutral mark.
 */
const MARKS = new Map<string, Mark>([
  ["entra", { monogram: "En", logo: { light: microsoftEntraId } }],
  ["azure", { monogram: "Az", logo: { light: microsoftAzure } }],
  ["aws", { monogram: "Aw", logo: { light: awsLight, dark: awsDark } }],
  ["gcp", { monogram: "Gc", logo: { light: googleCloud } }],
  ["github", { monogram: "Gh", logo: { light: githubLight, dark: githubDark } }],
  ["gitlab", { monogram: "Gl", logo: { light: gitlab } }],
  ["kubernetes", { monogram: "K8", logo: { light: kubernetes } }],
  ["vault", { monogram: "Va", logo: { light: vaultLight, dark: vaultDark } }],
  ["delinea_secret_server", { monogram: "De", logo: { light: delinea } }],
  ["akeyless", { monogram: "Ak" }],
  ["conjur", { monogram: "Cj" }],
  // Sign-in providers shown on the User management page. They are not sources. Google Cloud keeps
  // `gcp`.
  ["google", { monogram: "Go", logo: { light: google } }],
  ["okta", { monogram: "Ok", logo: { light: okta, invertInDark: true } }],
  ["oidc", { monogram: "Id", logo: { light: openid } }],
]);

/** A card drawing, for Entra ID's neutral mark and for any integration Ilune does not know. */
const CARD = (
  <>
    <rect
      x="1.75"
      y="3.25"
      width="12.5"
      height="9.5"
      rx="1"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
    />
    <circle cx="5.5" cy="7.2" r="1.6" fill="currentColor" />
    <path
      d="M3.4 11c.4-1.3 1.2-1.9 2.1-1.9s1.7.6 2.1 1.9"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.2"
    />
    <path d="M9.2 6.5h3M9.2 9h2.2" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round" />
  </>
);

/** Ilune's drawings for some integrations. The rest use their monogram. */
const DRAWINGS = new Map<string, ReactNode>([
  ["entra", CARD],
  [
    "azure",
    <path
      key="azure"
      d="M4.6 12.5h7.2a2.7 2.7 0 0 0 .4-5.4 4 4 0 0 0-7.7-.9A3.2 3.2 0 0 0 4.6 12.5Z"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinejoin="round"
    />,
  ],
]);

function Neutral({ integration }: { integration: string }) {
  const mark = MARKS.get(integration);
  const drawing = DRAWINGS.get(integration) ?? (mark === undefined ? CARD : undefined);
  if (drawing === undefined) return <span className="source-monogram">{mark?.monogram}</span>;
  return (
    <svg viewBox="0 0 16 16" className="source-drawing">
      {drawing}
    </svg>
  );
}

/**
 * The mark of the integration a source belongs to: the owner's logo where Ilune has one, its
 * dark-theme version in the dark theme, otherwise Ilune's neutral mark. Always decorative: the
 * integration's name is written beside it.
 */
export function SourceMark({
  integration,
  size = 16,
  className,
}: {
  integration: string;
  size?: number;
  className?: string;
}) {
  const logo = MARKS.get(integration)?.logo;
  const classes = ["source-mark", className].filter(Boolean).join(" ");
  return (
    <span
      className={classes}
      style={{ width: size, height: size, fontSize: size }}
      aria-hidden="true"
    >
      {logo === undefined ? <Neutral integration={integration} /> : <LogoImages logo={logo} />}
    </span>
  );
}

function LogoImages({ logo }: { logo: Logo }) {
  if (logo.dark === undefined) {
    return (
      <img src={logo.light} alt="" className={logo.invertInDark ? "invert-on-dark" : undefined} />
    );
  }
  return (
    <>
      <img src={logo.light} alt="" className="on-light" />
      <img src={logo.dark} alt="" className="on-dark" />
    </>
  );
}
