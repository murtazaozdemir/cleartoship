import { pathClass } from '../utils/paths.js';

/**
 * Paths where a credential-shaped string is a fixture, not a deployed secret.
 * Findings here are reported at `low` so they are visible but never blocking.
 */
const NON_PRODUCTION_PATH =
  /(^|\/)(tests?|__tests__|__mocks__|__fixtures__|fixtures?|spec|specs|examples?|docs?|demo|samples?|e2e|cypress|playwright|stories|testdata)(\/|$)|\.(test|spec|stories|fixture)\.[a-z]+$|_test\.go$|(^|\/)(test_[^/]*\.py|conftest\.py)$|(^|\/)(README|CHANGELOG|CONTRIBUTING)/i;

const PROSE_FILE = /(^|\/)(README|CHANGELOG|CONTRIBUTING)/i;

/**
 * Whether a credential in this file is a fixture's. The list above matches a
 * folder name at any depth, and under a framework's route root a folder name is
 * a URL segment: `app/docs/page.tsx` is the page served at `/docs`, and
 * `app/examples/route.ts` an endpoint. `pathClass` has known that since
 * 2026-11-12 for the rules that read code; this scanner kept its own list, so a
 * database password in a shipping route was `low` and the run was clear. A path
 * counts as a fixture only when both agree, which can only narrow the demotion.
 */
export function isFixturePath(relPath: string): boolean {
  if (!NON_PRODUCTION_PATH.test(relPath)) return false;
  return PROSE_FILE.test(relPath) || pathClass(relPath) !== 'production';
}

const FIXTURE_FILE_NAME =
  /\.(test|spec|stories|fixture)\.[a-z]+$|_test\.go$|(^|\/)(test_[^/]*\.py|conftest\.py)$|(^|\/)(README|CHANGELOG|CONTRIBUTING)/i;

/**
 * Whether a credential *value* in this file may be reported at `low`. Decided
 * 2026-12-25: a folder name never demotes a real-looking secret, inside a route
 * root or out of it. `src/api/v1/specs/handler.ts` is a handler, `demo/` is
 * often what is deployed, and a key that works is burned wherever it was
 * committed. Obviously fake values never get this far (the placeholder test
 * drops them). What still demotes is the file's own name saying it is a test,
 * an example or prose: `pay.test.ts`, `.env.example`, `README.md`.
 */
export function isFixtureFileName(relPath: string): boolean {
  return FIXTURE_FILE_NAME.test(relPath);
}
