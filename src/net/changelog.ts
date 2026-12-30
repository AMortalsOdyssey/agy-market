import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { compareSemver } from '../plugins/installer.js';
import {
  assertSafeRemoteHttpsUrl,
  fetchWithTimeout,
  isValidGithubSlug,
  resolveEffectiveNpmRegistry,
  USER_AGENT,
} from './http.js';
import type { ChangelogCommit, ChangelogRelease, MarketSettings, PluginChangelogResult } from '../types.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PKG_ROOT = path.resolve(__dirname, '..', '..');

const CACHE_TTL_MS = 30 * 60_000;
const FALLBACK_CACHE_TTL_MS = 5 * 60_000;
const SNAPSHOT_MAX_AGE_MS = 36 * 60 * 60_000;
const MAX_BODY_CHARS = 8_000;
const MAX_CHANGELOG_CACHE_ENTRIES = 128;
const SEMVER_LIKE_RE = /^v?\d+(?:\.\d+){1,2}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/i;

const changelogCache = new Map<string, { expiresAt: number; data: PluginChangelogResult }>();

function getChangelogCached(key: string, now: number): PluginChangelogResult | null {
  const hit = changelogCache.get(key);
  if (!hit) return null;
  if (now >= hit.expiresAt) {
    changelogCache.delete(key);
    return null;
  }
  changelogCache.delete(key);
  changelogCache.set(key, hit);
  return hit.data;
}

function setChangelogCached(key: string, entry: { expiresAt: number; data: PluginChangelogResult }): void {
  if (changelogCache.has(key)) changelogCache.delete(key);
  changelogCache.set(key, entry);
  while (changelogCache.size > MAX_CHANGELOG_CACHE_ENTRIES) {
    const oldest = changelogCache.keys().next().value;
    if (oldest === undefined) break;
    changelogCache.delete(oldest);
  }
}

interface UpdatesSnapshotFile {
  generatedAt?: string;
  updates?: Record<
    string,
    {
      release?: ChangelogRelease | null;
      commits?: ChangelogCommit[];
      fetchedAt?: string;
    }
  >;
}

interface LoadedUpdatesSnapshotEntry {
  release?: ChangelogRelease | null;
  commits?: ChangelogCommit[];
  fetchedAt?: string;
  snapshotGeneratedAt?: string;
}

const MAX_UPDATES_SNAPSHOT_FILE_CACHE = 8;
const updatesSnapshotFileCache = new Map<string, { mtimeMs: number; size: number; doc: UpdatesSnapshotFile }>();

function readMemoizedUpdatesSnapshot(snapshotPath: string): UpdatesSnapshotFile | null {
  let st: fs.Stats;
  try {
    st = fs.statSync(snapshotPath);
  } catch {
    updatesSnapshotFileCache.delete(snapshotPath);
    return null;
  }
  const hit = updatesSnapshotFileCache.get(snapshotPath);
  if (hit && hit.mtimeMs === st.mtimeMs && hit.size === st.size) {
    return hit.doc;
  }
  const doc = JSON.parse(fs.readFileSync(snapshotPath, 'utf8')) as UpdatesSnapshotFile;
  if (updatesSnapshotFileCache.has(snapshotPath)) updatesSnapshotFileCache.delete(snapshotPath);
  updatesSnapshotFileCache.set(snapshotPath, { mtimeMs: st.mtimeMs, size: st.size, doc });
  while (updatesSnapshotFileCache.size > MAX_UPDATES_SNAPSHOT_FILE_CACHE) {
    const oldest = updatesSnapshotFileCache.keys().next().value;
    if (oldest === undefined) break;
    updatesSnapshotFileCache.delete(oldest);
  }
  return doc;
}

function loadLocalUpdatesSnapshot(
  keyCandidates: string[],
  snapshotPath = path.join(PKG_ROOT, 'data', 'updates-snapshot.json'),
): LoadedUpdatesSnapshotEntry | null {
  try {
    const doc = readMemoizedUpdatesSnapshot(snapshotPath);
    if (!doc?.updates) return null;
    for (const k of keyCandidates) {
      if (!k) continue;
      const found = doc.updates[k] ?? doc.updates[k.toLowerCase()];
      if (found) {
        return {
          ...found,
          snapshotGeneratedAt: typeof doc.generatedAt === 'string' ? doc.generatedAt : undefined,
        };
      }
    }
  } catch {
    // ignore malformed snapshot
  }
  return null;
}

function isSnapshotReleaseFresh(
  snapEntry: LoadedUpdatesSnapshotEntry,
  opts: { currentVersion?: string | null; latestVersion?: string | null; now: number; maxAgeMs: number },
): boolean {
  const release = snapEntry.release;
  if (!release) return false;

  const snapTag = release.tag?.trim();
  if (!snapTag) return false;

  if (SEMVER_LIKE_RE.test(snapTag)) {
    for (const knownVer of [opts.latestVersion, opts.currentVersion]) {
      const cleaned = knownVer?.trim();
      if (cleaned && SEMVER_LIKE_RE.test(cleaned) && compareSemver(cleaned, snapTag) > 0) {
        return false;
      }
    }
  }

  const stamp = snapEntry.fetchedAt ?? snapEntry.snapshotGeneratedAt;
  const stampMs = stamp ? Date.parse(stamp) : NaN;
  if (!Number.isFinite(stampMs)) return false;
  if (opts.now - stampMs > opts.maxAgeMs) return false;

  return true;
}

export function clearChangelogCache(): void {
  changelogCache.clear();
  updatesSnapshotFileCache.clear();
}

export async function fetchPluginChangelog(opts: {
  pluginName: string;
  github?: string | null;
  npm?: string | null;
  currentVersion?: string | null;
  latestVersion?: string | null;
  settings: MarketSettings;
  snapshotPath?: string;
  snapshotMaxAgeMs?: number;
  skipNetwork?: boolean;
  fetchImpl?: typeof fetch;
}): Promise<PluginChangelogResult> {
  const rawGithub = opts.github?.trim() ?? '';
  const validGithub = isValidGithubSlug(rawGithub) ? rawGithub : null;
  const cacheKey = `${opts.pluginName.toLowerCase()}:${validGithub ?? ''}:${opts.npm ?? ''}:${opts.currentVersion ?? ''}:${opts.latestVersion ?? ''}`;
  const now = Date.now();
  const cached = getChangelogCached(cacheKey, now);
  if (cached) {
    return cached;
  }

  const fallbackUrl = validGithub
    ? `https://github.com/${validGithub}/releases`
    : opts.npm
      ? `https://www.npmjs.com/package/${opts.npm}?activeTab=versions`
      : undefined;

  const snapshotMaxAgeMs =
    typeof opts.snapshotMaxAgeMs === 'number' && Number.isFinite(opts.snapshotMaxAgeMs) && opts.snapshotMaxAgeMs >= 0
      ? opts.snapshotMaxAgeMs
      : SNAPSHOT_MAX_AGE_MS;

  // 1. Check daily synced updates-snapshot.json (zero API quota cost when fresh & version-aligned)
  const snapEntry = loadLocalUpdatesSnapshot(
    [validGithub ?? '', opts.pluginName, opts.npm ?? ''],
    opts.snapshotPath,
  );
  let snapshotFallback: PluginChangelogResult | null = null;
  if (snapEntry && (snapEntry.release || (snapEntry.commits && snapEntry.commits.length > 0))) {
    const releases = snapEntry.release ? [snapEntry.release] : [];
    const commits = Array.isArray(snapEntry.commits) ? snapEntry.commits : [];
    const result: PluginChangelogResult = {
      source: releases.length > 0 ? 'snapshot' : 'github-commits',
      releases,
      commits,
      url: snapEntry.release?.url ?? fallbackUrl,
      fetchedAt: snapEntry.fetchedAt ?? snapEntry.snapshotGeneratedAt ?? new Date().toISOString(),
    };
    snapshotFallback = result;
    if (
      opts.skipNetwork ||
      isSnapshotReleaseFresh(snapEntry, {
        currentVersion: opts.currentVersion,
        latestVersion: opts.latestVersion,
        now,
        maxAgeMs: snapshotMaxAgeMs,
      })
    ) {
      setChangelogCached(cacheKey, { expiresAt: now + CACHE_TTL_MS, data: result });
      return result;
    }
  }

  if (opts.skipNetwork) {
    return {
      source: 'none',
      releases: [],
      commits: [],
      url: fallbackUrl,
      fetchedAt: new Date().toISOString(),
    };
  }

  const doFetch = (url: string, init?: RequestInit & { ssrfSafe?: boolean | 'redirects' }) =>
    fetchWithTimeout(url, { ...init, timeoutMs: 8_000, fetchImpl: opts.fetchImpl });
  const ghHeaders: Record<string, string> = {
    Accept: 'application/vnd.github+json',
    'User-Agent': USER_AGENT,
  };
  const ghToken = process.env['GITHUB_TOKEN'] || process.env['GH_TOKEN'];
  if (ghToken) ghHeaders.Authorization = `Bearer ${ghToken}`;

  // 2. GitHub Releases API (only for strictly validated owner/repo slugs)
  if (validGithub) {
    try {
      const res = await doFetch(`https://api.github.com/repos/${validGithub}/releases?per_page=10`, {
        headers: ghHeaders,
        ssrfSafe: 'redirects',
      });
      if (res.ok) {
        const raw = (await res.json()) as Array<{
          tag_name?: string;
          name?: string;
          body?: string;
          html_url?: string;
          published_at?: string;
          draft?: boolean;
        }>;
        if (Array.isArray(raw) && raw.length > 0) {
          const nonDraft = raw.filter((r) => !r.draft && r.tag_name);
          let selected = nonDraft;
          if (opts.currentVersion) {
            const newer = nonDraft.filter(
              (r) => r.tag_name && compareSemver(r.tag_name, opts.currentVersion!) > 0,
            );
            if (newer.length > 0) selected = newer;
            else selected = nonDraft.slice(0, 3);
          } else {
            selected = nonDraft.slice(0, 5);
          }
          const releases: ChangelogRelease[] = selected.slice(0, 5).map((r) => ({
            tag: r.tag_name ?? '',
            name: (r.name || r.tag_name || '').trim(),
            publishedAt: r.published_at ?? null,
            url: r.html_url ?? fallbackUrl ?? null,
            body: (r.body ?? '').trim().slice(0, MAX_BODY_CHARS),
          }));
          if (releases.length > 0) {
            const out: PluginChangelogResult = {
              source: 'github-release',
              releases,
              commits: [],
              url: releases[0]?.url ?? fallbackUrl,
              fetchedAt: new Date().toISOString(),
            };
            setChangelogCached(cacheKey, { expiresAt: now + CACHE_TTL_MS, data: out });
            return out;
          }
        }
      }
    } catch {
      // fall through to commits
    }

    // 3. Fallback: recent commits on default branch
    try {
      const res = await doFetch(`https://api.github.com/repos/${validGithub}/commits?per_page=12`, {
        headers: ghHeaders,
        ssrfSafe: 'redirects',
      });
      if (res.ok) {
        const raw = (await res.json()) as Array<{
          sha?: string;
          html_url?: string;
          commit?: { message?: string; author?: { date?: string } };
        }>;
        if (Array.isArray(raw) && raw.length > 0) {
          const commits: ChangelogCommit[] = raw
            .filter((c) => c.sha && c.commit?.message)
            .slice(0, 12)
            .map((c) => ({
              sha: c.sha!.slice(0, 7),
              message: c.commit!.message!.split('\n')[0]!.trim(),
              date: c.commit?.author?.date ?? null,
              url: c.html_url ?? `https://github.com/${validGithub}/commit/${c.sha}`,
            }));
          if (commits.length > 0) {
            const out: PluginChangelogResult = {
              source: 'github-commits',
              releases: [],
              commits,
              url: `https://github.com/${validGithub}/commits`,
              fetchedAt: new Date().toISOString(),
            };
            setChangelogCached(cacheKey, { expiresAt: now + CACHE_TTL_MS, data: out });
            return out;
          }
        }
      }
    } catch {
      // fall through to npm
    }
  }

  // 4. Fallback: npm publish timeline
  if (opts.npm) {
    try {
      const { registry: baseRegistry, isCustom } = resolveEffectiveNpmRegistry(opts.settings);
      const npmUrl = `${baseRegistry}/${encodeURIComponent(opts.npm)}`;
      if (isCustom) {
        await assertSafeRemoteHttpsUrl(npmUrl);
      }
      const res = await doFetch(npmUrl, {
        headers: { Accept: 'application/json' },
        ssrfSafe: isCustom ? true : 'redirects',
      });
      if (res.ok) {
        const data = (await res.json()) as { time?: Record<string, string> };
        const times = data.time ?? {};
        const versions = Object.entries(times)
          .filter(([k]) => k !== 'created' && k !== 'modified')
          .sort((a, b) => Date.parse(b[1]) - Date.parse(a[1]))
          .slice(0, 8);
        if (versions.length > 0) {
          const releases: ChangelogRelease[] = versions.map(([ver, publishedAt]) => ({
            tag: `v${ver}`,
            name: `${opts.npm}@${ver}`,
            publishedAt,
            url: `https://www.npmjs.com/package/${opts.npm}/v/${ver}`,
            body: '',
          }));
          const out: PluginChangelogResult = {
            source: 'npm',
            releases,
            commits: [],
            url: `https://www.npmjs.com/package/${opts.npm}?activeTab=versions`,
            fetchedAt: new Date().toISOString(),
          };
          setChangelogCached(cacheKey, { expiresAt: now + CACHE_TTL_MS, data: out });
          return out;
        }
      }
    } catch {
      // ignore
    }
  }

  if (snapshotFallback) {
    setChangelogCached(cacheKey, { expiresAt: now + FALLBACK_CACHE_TTL_MS, data: snapshotFallback });
    return snapshotFallback;
  }

  const none: PluginChangelogResult = {
    source: 'none',
    releases: [],
    commits: [],
    url: fallbackUrl,
    fetchedAt: new Date().toISOString(),
  };
  setChangelogCached(cacheKey, { expiresAt: now + FALLBACK_CACHE_TTL_MS, data: none });
  return none;
}
