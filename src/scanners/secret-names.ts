/**
 * What an environment variable's name says about it: a secret, public by
 * design, or inlined into the browser on purpose. Split out of `secrets.ts`
 * on 2026-12-25, when CTS033 and CTS040 were given one shared test.
 */

/**
 * Env var names that are meant to be public even though they read like secrets.
 *
 * Each of the vendor names below is documented by that vendor as a client-side
 * identifier: PostHog's project API key (`phc_…`; the *personal* key is a different
 * name), Mapbox `pk.` tokens, a Google Maps browser key (restricted by referrer),
 * Mixpanel's project token, Algolia's search-only key, reCAPTCHA/Turnstile site keys,
 * Amplitude's API key, Logo.dev's publishable token. On a batch of 154 real repos
 * about half of the `NEXT_PUBLIC_` findings were these, reported as critical
 * secrets in the bundle.
 */
export const PUBLIC_BY_DESIGN =
  /(ANON_KEY|PUBLISHABLE_KEY|PUBLIC_KEY|CLIENT_ID|MEASUREMENT_ID|PROJECT_ID|APP_ID|SENDER_ID|FIREBASE_API_KEY|MAPBOX_TOKEN|POSTHOG_KEY|SENTRY_DSN|SHOPIFY_API_KEY|POSTHOG_(PROJECT_)?(API_)?(KEY|TOKEN)|MAPBOX_(API_|ACCESS_|PUBLIC_)?TOKEN|GOOGLE_MAPS(_API)?_KEY|MAPS_API_KEY|MIXPANEL_TOKEN|AMPLITUDE_API_KEY|ALGOLIA_SEARCH(_API)?_KEY|SITE_?KEY|LOGO_?DEV_TOKEN)$/;
export const SECRETY_NAME = /(SECRET|SERVICE_ROLE|PRIVATE|PASSWORD|PASSWD|_TOKEN|API_KEY|ACCESS_KEY|CREDENTIAL)/;
/** Prefixes a bundler inlines into the browser on purpose; CTS031 judges those names. */
const CLIENT_ENV_PREFIX = /^(NEXT_PUBLIC_|VITE_|PUBLIC_|EXPO_PUBLIC_|REACT_APP_|GATSBY_)/;

/**
 * An environment variable that is server-side and named as a secret. One test
 * shared by CTS033, which reports a client component reading such a name, and
 * CTS040, which stands down for it — so nothing one skips is missed by the other.
 */
export function isServerSecretName(name: string): boolean {
  return SECRETY_NAME.test(name) && !CLIENT_ENV_PREFIX.test(name) && !PUBLIC_BY_DESIGN.test(name);
}
