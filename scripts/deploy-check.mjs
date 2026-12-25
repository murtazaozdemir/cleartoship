#!/usr/bin/env node
// deploy-check: a green job is not a deploy. deploy-site.yml runs this twice: before
// the deploy, to record which version the live Worker serves, and after it, to prove
// the live Worker now serves the version this job uploaded.
//
//   node ../scripts/deploy-check.mjs before    (WORKER_NAME, FIRST_DEPLOY)
//   node ../scripts/deploy-check.mjs confirm   (WORKER_NAME, BEFORE_VERSIONS, WRANGLER_OUTPUT_FILE_PATH)
//
// Run from site/. It used to be shell in the workflow, which took "the last UUID in
// the text of `wrangler deployments list`" as the live version (during a gradual
// deployment that can be the old one) and let ANY version pass when the read before
// the deploy had failed. Audit of 2026-12-25, rows 1-4 (TODO.md, kits section).
//
// Node, no packages. Every wait is a bounded number of tries; nothing runs on a timer.
import { execFile } from 'node:child_process';
import { appendFileSync, existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
export const TRIES = { before: { attempts: 3, waitMs: 4000 }, live: { attempts: 6, waitMs: 5000 } };
const WRANGLER_TIMEOUT_MS = 90_000;

export class CheckFailed extends Error {}
const fail = (msg) => {
  throw new CheckFailed(msg);
};

/** `wrangler deployments status --json`: { id, created_on, versions: [{ version_id, percentage }] }. */
export function parseDeployment(stdout) {
  const s = String(stdout ?? '').trim();
  let data;
  try {
    data = JSON.parse(s);
  } catch {
    const a = s.indexOf('{');
    const b = s.lastIndexOf('}');
    if (a < 0 || b < a) fail('wrangler printed no JSON.');
    try {
      data = JSON.parse(s.slice(a, b + 1));
    } catch {
      fail('wrangler printed JSON that does not parse.');
    }
  }
  if (!data || !Array.isArray(data.versions)) fail("wrangler's JSON has no versions in it.");
  const versions = data.versions.map((v) => ({ id: String(v?.version_id ?? ''), percentage: Number(v?.percentage) }));
  if (!versions.length || versions.some((v) => !UUID.test(v.id) || !Number.isFinite(v.percentage))) {
    fail("wrangler's JSON has a version that is not a version id with a percentage.");
  }
  return { versions };
}

/** The version that takes all the traffic, or null while a gradual (split) deployment is live. */
export const fullVersion = (dep) => (dep.versions.length === 1 && dep.versions[0].percentage >= 100 ? dep.versions[0].id : null);
const describe = (dep) => dep.versions.map((v) => `${v.percentage}% ${v.id}`).join(', ');
const tail = (s, n = 6) => String(s).trim().split('\n').slice(-n).join(' | ').slice(0, 800);

/** The version id the deploy uploaded, from wrangler's output file (its last `deploy` entry), or null. */
export function deployedVersion(outputFile) {
  const entries = String(outputFile ?? '')
    .split('\n')
    .filter(Boolean)
    .flatMap((line) => {
      try {
        return [JSON.parse(line)];
      } catch {
        return [];
      }
    });
  return entries.filter((e) => e?.type === 'deploy' && UUID.test(String(e.version_id))).at(-1)?.version_id ?? null;
}

/** BEFORE_VERSIONS as the before step wrote it: 'none', or version ids joined by commas. */
export function parseBefore(text) {
  const s = String(text ?? '').trim();
  if (s === 'none') return { none: true, versions: [] };
  const versions = s.split(',').map((v) => v.trim()).filter(Boolean);
  if (!versions.length || !versions.every((v) => UUID.test(v))) {
    fail(`BEFORE_VERSIONS must be "none" or version ids; got "${s}". The before step did not record the live version, so nothing can be compared.`);
  }
  return { none: false, versions };
}

/** Has the live Worker moved to the new version? { done, ok, warn?, message }; `done: false` means read again. */
export function judge({ before, deployment, expected }) {
  const full = fullVersion(deployment);
  if (!full) return { done: false, message: `a split deployment is live (${describe(deployment)}); waiting for one version at 100%.` };
  if (expected) {
    if (full === expected) return { done: true, ok: true, message: `The live Worker serves ${full}, the version this job uploaded.` };
    return { done: false, message: `the live Worker serves ${full}, not ${expected}, the version this job uploaded.` };
  }
  if (before.none) return { done: true, ok: true, warn: true, message: `The live Worker serves ${full}. The deploy printed no version id and there was none before, so this is all that can be checked.` };
  if (before.versions.includes(full)) return { done: false, message: `the live Worker still serves ${full}, the version from before the deploy.` };
  return { done: true, ok: true, warn: true, message: `The live Worker moved to ${full}. The deploy printed no version id, so it is checked only as "changed".` };
}

const realRun = (cmd, args, cwd) =>
  new Promise((resolve) => {
    execFile(cmd, args, { cwd, timeout: WRANGLER_TIMEOUT_MS, maxBuffer: 8 * 1024 * 1024, env: process.env }, (err, stdout, stderr) => {
      resolve({ code: err ? (typeof err.code === 'number' ? err.code : 1) : 0, stdout: String(stdout), stderr: String(stderr) + (err && typeof err.code !== 'number' ? `\n${err.message}` : '') });
    });
  });
const realSleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** One read: { state: 'ok', deployment } | { state: 'none' } | { state: 'error', detail }. */
export async function readLive({ worker, dir, run = realRun }) {
  const bin = path.join(dir, 'node_modules', '.bin', 'wrangler'); // the pinned one, never one npx would download
  if (run === realRun && !existsSync(bin)) return { state: 'error', detail: `${bin} is missing: run npm ci first.` };
  const r = await run(bin, ['deployments', 'status', '--name', worker, '--json'], dir);
  if (r.code === 0) {
    try {
      return { state: 'ok', deployment: parseDeployment(r.stdout) };
    } catch (e) {
      return { state: 'error', detail: `${e.message} It printed: ${tail(r.stdout)}` };
    }
  }
  const said = `${r.stdout}\n${r.stderr}`;
  if (/has no deployments/i.test(said)) return { state: 'none' };
  return { state: 'error', detail: tail(said) };
}

async function tries({ attempts, waitMs }, once, { sleep, log }) {
  let last;
  for (let i = 1; i <= attempts; i++) {
    last = await once(i);
    if (last.done) return last;
    log(`try ${i} of ${attempts}: ${last.message}`);
    if (i < attempts) await sleep(waitMs);
  }
  return { ...last, done: false };
}

const annotate = (kind, msg) => `::${kind}::${String(msg).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A')}`;

/** The before step. Returns 'none' or the live version ids joined by commas; throws when the read failed. */
export async function before({ env, dir, run = realRun, sleep = realSleep, log = console.log }) {
  const worker = env.WORKER_NAME;
  if (!worker) fail('WORKER_NAME is not set.');
  const r = await tries(TRIES.before, async () => {
    const live = await readLive({ worker, dir, run });
    if (live.state === 'ok') return { done: true, value: live.deployment.versions.map((v) => v.id).join(','), message: `live: ${describe(live.deployment)}` };
    if (live.state === 'none') return { done: true, value: 'none', message: `${worker} has no deployment yet.` };
    return { done: false, message: `wrangler could not read ${worker}'s live version: ${live.detail}` };
  }, { sleep, log });
  if (r.done) {
    log(`Live version before the deploy: ${r.value}`);
    return r.value;
  }
  // A failed read is not "nothing is live": with nothing to compare, any "after" would pass.
  // Only a person who knows this is the first deploy may say so.
  if (env.FIRST_DEPLOY === 'true') {
    log(annotate('notice', `Could not read ${worker}'s live version; first_deploy was chosen, so there is taken to be none.`));
    return 'none';
  }
  fail(`Could not read ${worker}'s live version before deploying, so the deploy could not be checked: nothing was deployed. Last answer: ${r.message} Run the workflow again; if ${worker} has never been deployed, run it by hand with first_deploy ticked.`);
}

/** The confirm step. Throws CheckFailed when the deploy did not ship. */
export async function confirm({ env, dir, run = realRun, sleep = realSleep, log = console.log, readFile = (p) => (p && existsSync(p) ? readFileSync(p, 'utf8') : '') }) {
  const worker = env.WORKER_NAME;
  if (!worker) fail('WORKER_NAME is not set.');
  const prior = parseBefore(env.BEFORE_VERSIONS);
  const expected = deployedVersion(readFile(env.WRANGLER_OUTPUT_FILE_PATH));
  log(`Before: ${prior.none ? 'none' : prior.versions.join(', ')}. Uploaded: ${expected ?? 'not printed'}.`);
  if (expected && prior.versions.includes(expected)) fail(`The deploy printed version ${expected}, which was already live before it. Nothing new shipped.`);
  const live = await tries(TRIES.live, async () => {
    const r = await readLive({ worker, dir, run });
    if (r.state !== 'ok') return { done: false, message: r.state === 'none' ? 'wrangler says there is no deployment.' : `wrangler could not read it: ${r.detail}` };
    return judge({ before: prior, deployment: r.deployment, expected });
  }, { sleep, log });
  if (!live.done || !live.ok) fail(`The live Worker did not change to the new version: ${live.message} The job ran, but this deploy did not ship.`);
  log(annotate(live.warn ? 'warning' : 'notice', live.message));
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  const step = process.argv[2];
  const dir = process.cwd();
  try {
    if (step === 'before') {
      const value = await before({ env: process.env, dir });
      if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, `versions=${value}\n`);
      else console.log(`versions=${value}`);
    } else if (step === 'confirm') {
      await confirm({ env: process.env, dir });
      console.log(annotate('notice', `${process.env.WORKER_NAME} deployed and checked.`));
    } else {
      console.error('Usage: node ../scripts/deploy-check.mjs before|confirm (see the comment at the top)');
      process.exit(2);
    }
  } catch (e) {
    console.log(annotate('error', e instanceof CheckFailed ? e.message : `deploy-check crashed: ${e.stack ?? e}`));
    process.exit(1);
  }
}
