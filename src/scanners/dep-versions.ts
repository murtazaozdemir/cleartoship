import { safeRead } from '../utils/files.js';

/** Lockfiles are routinely megabytes; anything past this is not one. */
export const LOCKFILE_MAX_BYTES = 64_000_000;

/** What the resolver needs to know about one declared dependency. */
export interface VersionSubject {
  name: string;
  range: string;
  ecosystem: 'npm' | 'pypi';
  /** Manifest path, relative to the project root. */
  file: string;
}

/** One lockfile's answers. */
interface LockIndex {
  /** package-lock.json: install path (`apps/x/node_modules/next`) → version. */
  byPath: Map<string, string>;
  /** yarn.lock: `name@range` as written in an entry header → version. */
  bySpec: Map<string, string>;
  /** Any lockfile: name → version, first seen. The last resort before the range floor. */
  byName: Map<string, string>;
  /** poetry.lock, uv.lock, Pipfile.lock: PEP 503-normalised name → version. */
  pypi: Map<string, string>;
  npm: boolean;
  py: boolean;
}

/** PEP 503: `Flask_SQLAlchemy` and `flask-sqlalchemy` are one project. */
const pep503 = (name: string) => name.toLowerCase().replace(/[-_.]+/g, '-');

function readLock(root: string, dir: string): LockIndex | null {
  const at = (name: string) => safeRead(root, dir ? `${dir}/${name}` : name, LOCKFILE_MAX_BYTES);
  const idx: LockIndex = { byPath: new Map(), bySpec: new Map(), byName: new Map(), pypi: new Map(), npm: false, py: false };
  const setName = (name: string, version: string) => {
    if (!idx.byName.has(name)) idx.byName.set(name, version);
  };
  let any = false;

  // poetry.lock and uv.lock are TOML: `[[package]]`, then `name = "x"` and `version = "1.2.3"`.
  for (const lockName of ['poetry.lock', 'uv.lock']) {
    const text = at(lockName);
    if (!text) continue;
    idx.py = true;
    let name: string | null = null;
    for (const raw of text.split('\n')) {
      const line = raw.trim();
      if (line === '[[package]]') name = null;
      const kv = /^(name|version)\s*=\s*"([^"]+)"/.exec(line);
      if (!kv) continue;
      if (kv[1] === 'name') name = pep503(kv[2]!);
      else if (name && !idx.pypi.has(name)) idx.pypi.set(name, kv[2]!);
    }
  }
  const pipfileLock = at('Pipfile.lock');
  if (pipfileLock) {
    idx.py = true;
    try {
      const doc = JSON.parse(pipfileLock);
      for (const section of ['default', 'develop']) {
        for (const [n, e] of Object.entries<any>(doc[section] ?? {})) {
          const v = typeof e?.version === 'string' ? e.version.replace(/^==/, '') : null;
          if (v && !idx.pypi.has(pep503(n))) idx.pypi.set(pep503(n), v);
        }
      }
    } catch {
      /* malformed: fall back to the range floor */
    }
  }

  const npmLock = at('package-lock.json');
  if (npmLock) {
    any = idx.npm = true;
    try {
      const doc = JSON.parse(npmLock);
      for (const [path, entry] of Object.entries<any>(doc.packages ?? {})) {
        if (!entry?.version || !path.includes('node_modules/')) continue;
        idx.byPath.set(path, String(entry.version));
        // Only a hoisted top-level copy speaks for the name in general: a nested
        // `node_modules/a/node_modules/next` sorts first and is some transitive's copy.
        if (path.startsWith('node_modules/') && path.indexOf('/node_modules/', 1) === -1) {
          setName(path.slice('node_modules/'.length), String(entry.version));
        }
      }
      for (const [name, entry] of Object.entries<any>(doc.dependencies ?? {})) {
        if (entry?.version) setName(name, String(entry.version));
      }
    } catch {
      /* a malformed lockfile just means we fall back to the range floor */
    }
  }

  const pnpmLock = at('pnpm-lock.yaml');
  if (pnpmLock) {
    any = idx.npm = true;
    // Entries look like `/next@14.2.3:` (v6/v9) or `/next/14.2.3:` (v5). YAML
    // quotes a key that starts with `@`, so every scoped entry in a v9 lockfile
    // is written `'@babel/core@7.24.0':` — the quote has to be stepped over or
    // no scoped package ever resolves and OSV is asked about the range floor
    // instead of the version actually installed.
    const re = /^\s{2}['"]?\/?((?:@[^/\s'"]+\/)?[^/@\s'"]+)[@/](\d+\.\d+\.\d+[^\s:('"]*)/gm;
    let m: RegExpExecArray | null;
    while ((m = re.exec(pnpmLock)) !== null) setName(m[1]!, m[2]!);
  }

  const yarnLock = at('yarn.lock');
  if (yarnLock) {
    any = idx.npm = true;
    // Parsed line by line rather than with a regex: matching an entry header
    // and its indented `version` line in one pattern needs a nested quantifier,
    // which backtracks catastrophically on a crafted lockfile — and a lockfile
    // is exactly the attacker-influenced input this tool reads in CI.
    let pending: string[] = [];
    for (const rawLine of yarnLock.split('\n')) {
      if (rawLine.length === 0 || rawLine.startsWith('#')) continue;
      if (!/^\s/.test(rawLine)) {
        // Entry header: `"next@npm:^14.2.3", next@^14.0.0:`
        pending = rawLine
          .replace(/:\s*$/, '')
          .split(',')
          .map((part) => part.trim().replace(/^"|"$/g, ''))
          .filter(Boolean);
        continue;
      }
      const version = /^\s+version:?\s+"?([^"\s]+)"?\s*$/.exec(rawLine)?.[1];
      if (version && pending.length > 0) {
        for (const spec of pending) {
          idx.bySpec.set(spec.replace('@npm:', '@'), version);
          const cut = spec.lastIndexOf('@');
          if (cut > 0) setName(spec.slice(0, cut), version);
        }
        pending = [];
      }
    }
  }
  return any || idx.py ? idx : null;
}

/**
 * `^14.2.3` → `14.2.3`; `14.x`, `^1`, `==2` → `14.0.0`, `1.0.0`, `2.0.0`. An upper bound or
 * an exclusion is not a floor: `!=1.0,>=2.0` is 2.0, and `<3` alone has none.
 */
export function rangeFloor(raw: string): string | undefined {
  const range = raw.replace(/(<=?|!=)\s*[^\s,|]+/g, '').replace(/^[\s,]+|[\s,]+$/g, '');
  const full = /(\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.-]+)?)/.exec(range)?.[1];
  if (full && !/^\d+\.\d+\.[xX*]/.test(range.replace(/^[\^~>=<\s]+/, ''))) return full;
  const m = /^\s*(?:[\^~]|>=|==|~=)?\s*v?(\d+)(?:\.(\d+|[xX*]))?(?:\.[xX*])?\s*$/.exec(range);
  if (!m) return full;
  const minor = m[2] && /^\d+$/.test(m[2]) ? m[2] : '0';
  return `${m[1]}.${minor}.0`;
}

/**
 * The version actually installed for a declared dependency, as Node would find it:
 * the nearest lockfile at or above the manifest, then that manifest's own
 * `node_modules`, then each parent's. A workspace's `apps/x/node_modules/next` is
 * that workspace's copy, not the root's; a transitive `node_modules/a/node_modules/next`
 * is nobody's direct dependency. Both used to be read by name, first one wins.
 * With no lockfile entry, the range's floor: the oldest version the range permits.
 *
 * Keyed by ecosystem as well as name: `npm` and PyPI both publish a `click`, and a
 * shared key once handed the Python package the JavaScript one's lockfile version.
 */
export function versionResolver(root: string): (d: VersionSubject) => string | undefined {
  const locks = new Map<string, LockIndex | null>();
  const lockAt = (dir: string) => {
    if (!locks.has(dir)) locks.set(dir, readLock(root, dir));
    return locks.get(dir) ?? null;
  };
  return (d) => {
    const manifestDir = d.file.includes('/') ? d.file.slice(0, d.file.lastIndexOf('/')) : '';
    const parts = manifestDir ? manifestDir.split('/') : [];
    if (d.ecosystem === 'pypi') {
      for (let n = parts.length; n >= 0; n--) {
        const lock = lockAt(parts.slice(0, n).join('/'));
        if (!lock?.py) continue;
        const hit = lock.pypi.get(pep503(d.name));
        if (hit) return hit;
        break;
      }
    } else {
      for (let n = parts.length; n >= 0; n--) {
        const lockDir = parts.slice(0, n).join('/');
        const lock = lockAt(lockDir);
        if (!lock?.npm) continue;
        // Install paths are relative to the lockfile's directory.
        const below = parts.slice(n);
        for (let k = below.length; k >= 0; k--) {
          const prefix = below.slice(0, k).join('/');
          const hit = lock.byPath.get(`${prefix ? prefix + '/' : ''}node_modules/${d.name}`);
          if (hit) return hit;
        }
        const spec = lock.bySpec.get(`${d.name}@${d.range}`) ?? lock.byName.get(d.name);
        if (spec) return spec;
        break; // the nearest lockfile is the one that installed this manifest
      }
    }
    return rangeFloor(d.range);
  };
}

/** For the test that predates the resolver: every name the root lockfiles pin. */
export function rootLockVersions(root: string): Map<string, string> {
  const lock = readLock(root, '');
  return new Map([...(lock?.byName ?? new Map<string, string>())].map(([n, v]) => [`npm:${n}`, v]));
}
