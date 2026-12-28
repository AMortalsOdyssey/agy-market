import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { BUILTIN_CATALOG, BUILTIN_CATEGORIES, BUILTIN_SOURCE_LABEL } from './builtin.js';
import {
  assertSafeRemoteHttpsUrl,
  fetchGithubText,
  fetchWithTimeout,
  isValidGithubSlug,
  looksLikeHtmlErrorPage,
  readResponseBufferWithLimit,
  resolveEffectiveNpmRegistry,
} from '../net/http.js';
import { compareSemver } from '../plugins/installer.js';
import { redactText } from '../store/index.js';

const MAX_CATALOG_BYTES = 10 * 1024 * 1024;

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PKG_ROOT = path.resolve(__dirname, '..', '..');

export const DEFAULT_PUBLIC_CATALOG_URL = 'https://yawanaika.github.io/agy-market/plugins.json';
export const DEFAULT_GITHUB_SNAPSHOT_RAW_URL =
  'https://raw.githubusercontent.com/Yawanaika/agy-market/main/data/catalog-snapshot.json';

const GITHUB_SYNC_SOURCE_LABEL: LocalizedText = {
  zh: 'GitHub 每日同步目录',
  en: 'GitHub Daily Synced Catalog',
};
import type {
  CapabilityKind,
  CatalogPlugin,
  LocalizedText,
  MarketSettings,
  SourceStatus,
  UserCatalogConfig,
} from '../types.js';

export interface LoadedCatalog {
  plugins: CatalogPlugin[];
  categories: Record<string, LocalizedText>;
  sources: SourceStatus[];
  loadedAt: string;
}

const VALID_CAPABILITIES = new Set<CapabilityKind>([
  'shell',
  'network',
  'fs-read',
  'fs-write',
  'env',
  'credentials',
  'dynamic-code',
  'hooks',
  'mcp-server',
  'mcp-app',
]);

function normalizeLocalized(raw: unknown, fallback = ''): LocalizedText {
  if (typeof raw === 'string') {
    const clean = raw.trim();
    return { zh: clean || fallback, en: clean || fallback };
  }
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
    const rec = raw as Record<string, unknown>;
    const zh = typeof rec.zh === 'string' ? rec.zh.trim() : '';
    const en = typeof rec.en === 'string' ? rec.en.trim() : '';
    const anyStr = Object.values(rec).find((v): v is string => typeof v === 'string' && v.trim() !== '')?.trim() ?? fallback;
    return {
      zh: zh || en || anyStr,
      en: en || zh || anyStr,
    };
  }
  return { zh: fallback, en: fallback };
}

function normalizeCategories(raw: unknown): string[] {
  const arr = Array.isArray(raw) ? raw : typeof raw === 'string' ? [raw] : [];
  const out: string[] = [];
  const seen = new Set<string>();
  for (const item of arr) {
    if (typeof item !== 'string') continue;
    const slug = item.trim().toLowerCase();
    if (!slug || seen.has(slug)) continue;
    seen.add(slug);
    out.push(slug);
  }
  return out.length > 0 ? out : ['utility'];
}

function extractGithubSlug(url?: string): string | null {
  if (!url) return null;
  const m = /^https?:\/\/github\.com\/([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+?)(?:\.git)?(?:\/.*)?$/i.exec(url.trim());
  if (!m || !isValidGithubSlug(m[1])) return null;
  return m[1]!;
}

/**
 * Parse a single external catalog entry (compatible with both agy-market and dsh-market `plugins.json` schemas).
 */
export function parseExternalCatalogEntry(
  raw: unknown,
  source: { id: string; label: LocalizedText },
): CatalogPlugin | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  const name = typeof obj.name === 'string' ? obj.name.trim() : '';
  const rawUrl = typeof obj.url === 'string' ? obj.url.trim() : typeof obj.homepage === 'string' ? obj.homepage.trim() : '';
  const safeUrl = /^https:\/\//i.test(rawUrl) ? rawUrl : '';
  const rawHomepage = typeof obj.homepage === 'string' ? obj.homepage.trim() : '';
  const safeHomepage = /^https:\/\//i.test(rawHomepage) ? rawHomepage : undefined;

  const rawGithub = typeof obj.github === 'string' ? obj.github.trim() : '';
  const github = isValidGithubSlug(rawGithub) ? rawGithub : extractGithubSlug(safeUrl);
  const npm = typeof obj.npm === 'string' && obj.npm.trim() ? obj.npm.trim() : null;
  const rawTarball = typeof obj.tarball === 'string' ? obj.tarball.trim() : '';
  const tarball = /^https:\/\//i.test(rawTarball) ? rawTarball : null;

  if (!name || (!safeUrl && !npm && !github)) return null;

  const owner =
    typeof obj.owner === 'string' && obj.owner.trim()
      ? obj.owner.trim()
      : github
        ? github.split('/')[0]!
        : 'community';

  const id =
    typeof obj.id === 'string' && obj.id.trim()
      ? obj.id.trim()
      : name.toLowerCase().replace(/[^a-z0-9._-]+/g, '-');

  const caps = Array.isArray(obj.capabilities)
    ? obj.capabilities.filter((c): c is CapabilityKind => typeof c === 'string' && VALID_CAPABILITIES.has(c as CapabilityKind))
    : undefined;

  const redLines = Array.isArray(obj.capabilityRedLines)
    ? obj.capabilityRedLines.filter((s): s is string => typeof s === 'string' && s.trim() !== '')
    : undefined;

  return {
    id,
    name,
    displayName: typeof obj.displayName === 'string' && obj.displayName.trim() ? obj.displayName.trim() : name,
    owner,
    url: safeUrl || (github ? `https://github.com/${github}` : npm ? `https://www.npmjs.com/package/${npm}` : ''),
    homepage: safeHomepage,
    categories: normalizeCategories(obj.categories ?? obj.category),
    description: normalizeLocalized(obj.description, name),
    npm,
    github,
    tarball,
    version: typeof obj.version === 'string' ? obj.version.trim() : null,
    stars: typeof obj.stars === 'number' && Number.isFinite(obj.stars) ? obj.stars : null,
    downloads: typeof obj.downloads === 'number' && Number.isFinite(obj.downloads) ? obj.downloads : null,
    icon: typeof obj.icon === 'string' && /^https:\/\//.test(obj.icon) ? obj.icon : null,
    screenshots: Array.isArray(obj.screenshots)
      ? obj.screenshots.filter((s): s is string => typeof s === 'string' && /^https:\/\//.test(s))
      : undefined,
    keywords: Array.isArray(obj.keywords)
      ? obj.keywords.filter((k): k is string => typeof k === 'string' && k.trim() !== '')
      : undefined,
    capabilities: caps,
    capabilityRedLines: redLines,
    deprecated: obj.deprecated === true,
    replacement: typeof obj.replacement === 'string' ? obj.replacement.trim() : undefined,
    addedAt: typeof obj.addedAt === 'string' ? obj.addedAt : typeof obj.added === 'string' ? obj.added : undefined,
    source,
  };
}

interface NpmSearchResponse {
  objects?: Array<{
    package?: {
      name?: string;
      version?: string;
      description?: string;
      keywords?: string[];
      date?: string;
      publisher?: { username?: string };
      links?: { npm?: string; homepage?: string; repository?: string };
    };
    downloads?: { monthly?: number };
  }>;
}

function guessCategoriesFromKeywords(keywords: string[], desc: string): string[] {
  const hay = `${keywords.join(' ')} ${desc}`.toLowerCase();
  const cats: string[] = [];
  if (/\b(sql|mysql|postgres|sqlite|redis|mongo|database|db)\b/.test(hay)) cats.push('database');
  if (/\b(ssh|sftp|terminal|docker|k8s|devops|server|tunnel)\b/.test(hay)) cats.push('devops');
  if (/\b(memory|context|history|blackboard|rag|archive)\b/.test(hay)) cats.push('memory');
  if (/\b(cloud|cloudflare|aws|vercel|deploy|worker)\b/.test(hay)) cats.push('cloud');
  if (/\b(security|audit|guard|auth|scan)\b/.test(hay)) cats.push('security');
  if (/\b(test|qa|vitest|playwright|lint)\b/.test(hay)) cats.push('testing');
  if (/\b(ui|theme|dashboard|console|mcp-app)\b/.test(hay)) cats.push('ui');
  if (/\b(fast|speed|latency|batch|productivity)\b/.test(hay)) cats.push('productivity');
  return cats.length > 0 ? cats : ['utility'];
}

async function fetchNpmDiscovery(
  settings: MarketSettings,
): Promise<{ plugins: CatalogPlugin[]; status: SourceStatus }> {
  const label: LocalizedText = { zh: 'npm 社区实时发现', en: 'npm Live Discovery' };
  let baseRegistry: string;
  let isCustom: boolean;
  try {
    const resolved = resolveEffectiveNpmRegistry(settings);
    baseRegistry = resolved.registry;
    isCustom = resolved.isCustom;
  } catch (err) {
    return {
      plugins: [],
      status: {
        id: 'npm-live',
        kind: 'npm-live',
        label,
        where: settings.npmRegistry || '',
        status: 'failed',
        count: 0,
        skipped: 0,
        error: { code: 'policy', detail: redactText(err instanceof Error ? err.message : String(err)) },
        checkedAt: new Date().toISOString(),
      },
    };
  }

  if (!settings.enableNpmDiscovery) {
    return {
      plugins: [],
      status: {
        id: 'npm-live',
        kind: 'npm-live',
        label,
        where: baseRegistry,
        status: 'off',
        count: 0,
        skipped: 0,
      },
    };
  }

  if (isCustom) {
    try {
      await assertSafeRemoteHttpsUrl(baseRegistry);
    } catch (err) {
      return {
        plugins: [],
        status: {
          id: 'npm-live',
          kind: 'npm-live',
          label,
          where: baseRegistry,
          status: 'failed',
          count: 0,
          skipped: 0,
          error: { code: 'policy', detail: redactText(err instanceof Error ? err.message : String(err)) },
          checkedAt: new Date().toISOString(),
        },
      };
    }
  }

  const queries = ['keywords:agy-plugin', 'keywords:antigravity-plugin'];
  const discovered = new Map<string, CatalogPlugin>();
  let skipped = 0;
  let lastErr = '';

  for (const q of queries) {
    const searchUrl = `${baseRegistry}/-/v1/search?text=${encodeURIComponent(q)}&size=40`;
    try {
      const res = await fetchWithTimeout(searchUrl, {
        timeoutMs: 8_000,
        ssrfSafe: isCustom ? true : 'redirects',
      });
      if (!res.ok) {
        lastErr = `HTTP ${res.status}`;
        continue;
      }
      const data = (await res.json()) as NpmSearchResponse;
      for (const obj of data.objects ?? []) {
        const pkg = obj.package;
        if (!pkg?.name) {
          skipped += 1;
          continue;
        }
        const kw = Array.isArray(pkg.keywords) ? pkg.keywords : [];
        const hasAgyTag = kw.some((k) => /^(agy-plugin|antigravity-plugin|google-antigravity)$/i.test(k));
        if (!hasAgyTag) {
          skipped += 1;
          continue;
        }
        const desc = (pkg.description ?? pkg.name).trim();
        const repoUrl = pkg.links?.repository ?? pkg.links?.homepage ?? pkg.links?.npm ?? `https://www.npmjs.com/package/${pkg.name}`;
        const github = extractGithubSlug(pkg.links?.repository);
        discovered.set(pkg.name, {
          id: pkg.name,
          name: pkg.name,
          displayName: pkg.name,
          owner: pkg.publisher?.username ?? (github ? github.split('/')[0]! : 'npm'),
          url: repoUrl,
          homepage: pkg.links?.homepage,
          categories: guessCategoriesFromKeywords(kw, desc),
          description: { zh: desc, en: desc },
          npm: pkg.name,
          github,
          version: pkg.version ?? null,
          downloads: typeof obj.downloads?.monthly === 'number' ? obj.downloads.monthly : null,
          keywords: kw,
          addedAt: typeof pkg.date === 'string' ? pkg.date.slice(0, 10) : undefined,
          source: { id: 'npm-live', label },
        });
      }
    } catch (err) {
      lastErr = redactText(err instanceof Error ? err.message : String(err));
    }
  }

  const list = [...discovered.values()];
  return {
    plugins: list,
    status: {
      id: 'npm-live',
      kind: 'npm-live',
      label,
      where: baseRegistry,
      status: list.length > 0 || !lastErr ? 'ok' : 'failed',
      count: list.length,
      skipped,
      ...(list.length === 0 && lastErr ? { error: { code: 'network', detail: lastErr } } : {}),
      checkedAt: new Date().toISOString(),
    },
  };
}

async function loadExtraCatalog(
  cfg: UserCatalogConfig,
): Promise<{ plugins: CatalogPlugin[]; categories: Record<string, LocalizedText>; status: SourceStatus }> {
  const label = cfg.label ?? { zh: cfg.id, en: cfg.id };
  const where = cfg.url ?? cfg.file ?? '';
  const kind = cfg.url ? 'remote' : 'file';

  if (!cfg.enabled) {
    return {
      plugins: [],
      categories: {},
      status: { id: cfg.id, kind, label, where, status: 'off', count: 0, skipped: 0 },
    };
  }

  let rawJson: unknown;
  try {
    if (cfg.file) {
      const st = fs.statSync(cfg.file);
      if (!st.isFile()) {
        throw new Error('Local catalog path is not a regular file / 本地目录源不是普通文件');
      }
      if (st.size > MAX_CATALOG_BYTES) {
        throw new Error(`Local catalog file exceeds maximum allowed size (${MAX_CATALOG_BYTES} bytes)`);
      }
      const text = fs.readFileSync(cfg.file, 'utf8');
      rawJson = JSON.parse(text);
    } else if (cfg.url) {
      const safeUrl = await assertSafeRemoteHttpsUrl(cfg.url);
      const res = await fetchWithTimeout(safeUrl.toString(), { timeoutMs: 10_000, ssrfSafe: true });
      if (!res.ok) {
        return {
          plugins: [],
          categories: {},
          status: {
            id: cfg.id,
            kind,
            label,
            where,
            status: 'failed',
            count: 0,
            skipped: 0,
            error: { code: 'http', detail: `HTTP ${res.status}` },
            checkedAt: new Date().toISOString(),
          },
        };
      }
      const buf = await readResponseBufferWithLimit(res, MAX_CATALOG_BYTES);
      const text = buf.toString('utf8');
      if (looksLikeHtmlErrorPage(res.headers.get('content-type'), text)) {
        return {
          plugins: [],
          categories: {},
          status: {
            id: cfg.id,
            kind,
            label,
            where,
            status: 'failed',
            count: 0,
            skipped: 0,
            error: { code: 'invalid', detail: 'Received HTML instead of JSON' },
            checkedAt: new Date().toISOString(),
          },
        };
      }
      rawJson = JSON.parse(text);
    }
  } catch (err) {
    return {
      plugins: [],
      categories: {},
      status: {
        id: cfg.id,
        kind,
        label,
        where,
        status: 'failed',
        count: 0,
        skipped: 0,
        error: { code: cfg.file ? 'file' : 'network', detail: redactText(err instanceof Error ? err.message : String(err)) },
        checkedAt: new Date().toISOString(),
      },
    };
  }

  const rawPlugins = Array.isArray(rawJson)
    ? rawJson
    : rawJson && typeof rawJson === 'object' && Array.isArray((rawJson as { plugins?: unknown }).plugins)
      ? ((rawJson as { plugins: unknown[] }).plugins)
      : null;

  if (!rawPlugins) {
    return {
      plugins: [],
      categories: {},
      status: {
        id: cfg.id,
        kind,
        label,
        where,
        status: 'failed',
        count: 0,
        skipped: 0,
        error: { code: 'invalid', detail: 'Catalog JSON must be an array or { plugins: [...] }' },
        checkedAt: new Date().toISOString(),
      },
    };
  }

  const extraCats: Record<string, LocalizedText> = {};
  if (rawJson && typeof rawJson === 'object' && !Array.isArray(rawJson)) {
    const rawCats = (rawJson as { categories?: unknown }).categories;
    if (rawCats && typeof rawCats === 'object' && !Array.isArray(rawCats)) {
      for (const [k, v] of Object.entries(rawCats as Record<string, unknown>)) {
        extraCats[k.toLowerCase()] = normalizeLocalized(v, k);
      }
    }
  }

  const plugins: CatalogPlugin[] = [];
  let skipped = 0;
  for (const item of rawPlugins) {
    const parsed = parseExternalCatalogEntry(item, { id: cfg.id, label });
    if (parsed) plugins.push(parsed);
    else skipped += 1;
  }

  return {
    plugins,
    categories: extraCats,
    status: {
      id: cfg.id,
      kind,
      label,
      where,
      status: 'ok',
      count: plugins.length,
      skipped,
      checkedAt: new Date().toISOString(),
    },
  };
}

function mergePluginEntry(merged: Map<string, CatalogPlugin>, item: CatalogPlugin): void {
  const key = item.name.toLowerCase();
  const existing = merged.get(key);
  if (!existing) {
    merged.set(key, item);
    return;
  }
  // Enrich existing curated entry with fresher live metadata without wiping curated copy or downgrading version
  if (item.version && (!existing.version || compareSemver(item.version, existing.version) > 0)) {
    existing.version = item.version;
  }
  if (typeof item.stars === 'number') existing.stars = item.stars;
  if (typeof item.downloads === 'number') existing.downloads = item.downloads;
  if (item.npm && !existing.npm) existing.npm = item.npm;
  if (item.github && !existing.github) existing.github = item.github;
  if (item.homepage && !existing.homepage) existing.homepage = item.homepage;
  if (item.icon) existing.icon = item.icon;
  if (item.screenshots && item.screenshots.length > 0 && (!existing.screenshots || existing.screenshots.length === 0)) {
    existing.screenshots = item.screenshots;
  }
  if (item.components && !existing.components) existing.components = item.components;
  if (item.capabilities && (!existing.capabilities || existing.capabilities.length === 0)) {
    existing.capabilities = item.capabilities;
  }
  if (item.keywords && item.keywords.length > 0 && (!existing.keywords || existing.keywords.length === 0)) {
    existing.keywords = item.keywords;
  }
}

function parseCatalogDocument(
  rawJson: unknown,
  source: { id: string; label: LocalizedText },
): { plugins: CatalogPlugin[]; categories: Record<string, LocalizedText>; skipped: number } | null {
  const rawPlugins = Array.isArray(rawJson)
    ? rawJson
    : rawJson && typeof rawJson === 'object' && Array.isArray((rawJson as { plugins?: unknown }).plugins)
      ? ((rawJson as { plugins: unknown[] }).plugins)
      : null;
  if (!rawPlugins) return null;

  const categories: Record<string, LocalizedText> = {};
  if (rawJson && typeof rawJson === 'object' && !Array.isArray(rawJson)) {
    const rawCats = (rawJson as { categories?: unknown }).categories;
    if (rawCats && typeof rawCats === 'object' && !Array.isArray(rawCats)) {
      for (const [k, v] of Object.entries(rawCats as Record<string, unknown>)) {
        categories[k.toLowerCase()] = normalizeLocalized(v, k);
      }
    }
  }

  const plugins: CatalogPlugin[] = [];
  let skipped = 0;
  for (const item of rawPlugins) {
    const parsed = parseExternalCatalogEntry(item, source);
    if (parsed) plugins.push(parsed);
    else skipped += 1;
  }
  return { plugins, categories, skipped };
}

function loadLocalSnapshot(
  snapshotPath = path.join(PKG_ROOT, 'data', 'catalog-snapshot.json'),
): { plugins: CatalogPlugin[]; categories: Record<string, LocalizedText> } | null {
  if (!fs.existsSync(snapshotPath)) return null;
  try {
    const raw = JSON.parse(fs.readFileSync(snapshotPath, 'utf8')) as unknown;
    const parsed = parseCatalogDocument(raw, { id: 'github-sync', label: GITHUB_SYNC_SOURCE_LABEL });
    if (!parsed) return null;
    return { plugins: parsed.plugins, categories: parsed.categories };
  } catch {
    return null;
  }
}

async function fetchPublicSyncedCatalog(
  settings: MarketSettings,
): Promise<{ plugins: CatalogPlugin[]; categories: Record<string, LocalizedText>; status: SourceStatus }> {
  const customEnvUrl = process.env['AGY_MARKET_CATALOG_URL']?.trim() || '';
  const isCustomPrimary = Boolean(customEnvUrl);
  const primaryUrl = (customEnvUrl || DEFAULT_PUBLIC_CATALOG_URL).replace(/\/+$/, '');
  const rawFallbackUrl = DEFAULT_GITHUB_SNAPSHOT_RAW_URL;
  const source = { id: 'github-sync', label: GITHUB_SYNC_SOURCE_LABEL };

  const fetchPrimary = async (): Promise<string> => {
    if (isCustomPrimary) {
      await assertSafeRemoteHttpsUrl(primaryUrl);
    }
    const res = await fetchWithTimeout(primaryUrl, {
      timeoutMs: 8_000,
      ssrfSafe: isCustomPrimary ? true : 'redirects',
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const buf = await readResponseBufferWithLimit(res, MAX_CATALOG_BYTES);
    const text = buf.toString('utf8');
    if (looksLikeHtmlErrorPage(res.headers.get('content-type'), text)) {
      throw new Error('Received HTML instead of JSON');
    }
    return text;
  };

  // In CN region, prefer proxy-capable raw GitHub snapshot first, then GitHub Pages;
  // in global region, prefer GitHub Pages CDN first, then raw GitHub snapshot.
  const attempts: Array<{ label: string; run: () => Promise<string> }> =
    settings.region === 'cn'
      ? [
          {
            label: rawFallbackUrl,
            run: async () =>
              (await fetchGithubText(rawFallbackUrl, {
                region: settings.region,
                customProxy: settings.githubProxy,
                timeoutMs: 8_000,
              })).text,
          },
          {
            label: primaryUrl,
            run: fetchPrimary,
          },
        ]
      : [
          {
            label: primaryUrl,
            run: fetchPrimary,
          },
          {
            label: rawFallbackUrl,
            run: async () =>
              (await fetchGithubText(rawFallbackUrl, {
                region: settings.region,
                customProxy: settings.githubProxy,
                timeoutMs: 8_000,
              })).text,
          },
        ];

  let lastErr = '';
  for (const attempt of attempts) {
    try {
      const text = await attempt.run();
      const rawJson = JSON.parse(text) as unknown;
      const parsed = parseCatalogDocument(rawJson, source);
      if (!parsed || parsed.plugins.length === 0) {
        lastErr = 'Catalog JSON empty or invalid';
        continue;
      }
      return {
        plugins: parsed.plugins,
        categories: parsed.categories,
        status: {
          id: 'github-sync',
          kind: 'github-sync',
          label: GITHUB_SYNC_SOURCE_LABEL,
          where: attempt.label,
          status: 'ok',
          count: parsed.plugins.length,
          skipped: parsed.skipped,
          checkedAt: new Date().toISOString(),
        },
      };
    } catch (err) {
      lastErr = redactText(err instanceof Error ? err.message : String(err));
    }
  }

  return {
    plugins: [],
    categories: {},
    status: {
      id: 'github-sync',
      kind: 'github-sync',
      label: GITHUB_SYNC_SOURCE_LABEL,
      where: primaryUrl,
      status: 'failed',
      count: 0,
      skipped: 0,
      error: { code: 'network', detail: lastErr || 'Unavailable' },
      checkedAt: new Date().toISOString(),
    },
  };
}

export class CatalogService {
  private cache: { data: LoadedCatalog; expiresAt: number; offlineOnly: boolean; cacheKey: string } | null = null;
  private inFlightOnline: { key: string; promise: Promise<LoadedCatalog> } | null = null;
  private inFlightOffline: { key: string; promise: Promise<LoadedCatalog> } | null = null;
  private generation = 0;

  invalidate(): void {
    this.generation += 1;
    this.cache = null;
    this.inFlightOnline = null;
    this.inFlightOffline = null;
  }

  private buildCacheKey(
    settings: MarketSettings,
    userCatalogs: UserCatalogConfig[],
    snapshotPath?: string,
  ): string {
    return JSON.stringify({
      snapshotPath: snapshotPath ?? '',
      region: settings.region,
      githubProxy: settings.githubProxy,
      npmRegistry: settings.npmRegistry,
      enableNpmDiscovery: settings.enableNpmDiscovery,
      envCatalogUrl: process.env['AGY_MARKET_CATALOG_URL']?.trim() ?? '',
      userCatalogs: userCatalogs.map((c) => ({
        id: c.id,
        url: c.url ?? '',
        file: c.file ?? '',
        enabled: c.enabled,
      })),
    });
  }

  async load(
    settings: MarketSettings,
    userCatalogs: UserCatalogConfig[],
    opts?: { forceRefresh?: boolean; skipNetwork?: boolean; snapshotPath?: string },
  ): Promise<LoadedCatalog> {
    const skipNetwork = Boolean(opts?.skipNetwork);
    const forceRefresh = Boolean(opts?.forceRefresh);
    const cacheKey = this.buildCacheKey(settings, userCatalogs, opts?.snapshotPath);
    const now = Date.now();

    if (
      !forceRefresh &&
      this.cache &&
      now < this.cache.expiresAt &&
      this.cache.cacheKey === cacheKey &&
      (skipNetwork || !this.cache.offlineOnly)
    ) {
      return this.cache.data;
    }

    // Deduplicate concurrent identical requests
    if (!forceRefresh) {
      if (this.inFlightOnline && this.inFlightOnline.key === cacheKey) {
        return this.inFlightOnline.promise;
      }
      if (skipNetwork && this.inFlightOffline && this.inFlightOffline.key === cacheKey) {
        return this.inFlightOffline.promise;
      }
    }

    const gen = this.generation;
    const run = (async (): Promise<LoadedCatalog> => {
      const merged = new Map<string, CatalogPlugin>();
      const categories: Record<string, LocalizedText> = { ...BUILTIN_CATEGORIES };
      const sources: SourceStatus[] = [];

      // 1. Built-in curated catalog (always available offline)
      for (const p of BUILTIN_CATALOG) {
        merged.set(p.name.toLowerCase(), structuredClone(p));
      }
      sources.push({
        id: 'builtin',
        kind: 'builtin',
        label: BUILTIN_SOURCE_LABEL,
        where: 'bundled',
        status: 'ok',
        count: BUILTIN_CATALOG.length,
        skipped: 0,
        checkedAt: new Date().toISOString(),
      });

      // 1b. Local bundled/checked-in GitHub sync snapshot (offline fallback)
      const localSnap = loadLocalSnapshot(opts?.snapshotPath);
      if (localSnap) {
        Object.assign(categories, localSnap.categories);
        for (const item of localSnap.plugins) {
          mergePluginEntry(merged, item);
        }
        if (skipNetwork) {
          sources.push({
            id: 'github-sync',
            kind: 'github-sync',
            label: GITHUB_SYNC_SOURCE_LABEL,
            where: opts?.snapshotPath ?? 'bundled-snapshot',
            status: 'ok',
            count: localSnap.plugins.length,
            skipped: 0,
            checkedAt: new Date().toISOString(),
          });
        }
      }

      // 2 & 3. Live daily GitHub-synced public catalog + Live npm discovery (in parallel)
      if (!skipNetwork) {
        const [syncedRes, npmRes] = await Promise.all([
          fetchPublicSyncedCatalog(settings),
          fetchNpmDiscovery(settings),
        ]);
        sources.push(syncedRes.status);
        Object.assign(categories, syncedRes.categories);
        for (const item of syncedRes.plugins) {
          mergePluginEntry(merged, item);
        }

        sources.push(npmRes.status);
        for (const item of npmRes.plugins) {
          const key = item.name.toLowerCase();
          const existing = merged.get(key);
          if (existing) {
            if (item.version && (!existing.version || compareSemver(item.version, existing.version) > 0)) {
              existing.version = item.version;
            }
            if (typeof item.downloads === 'number') existing.downloads = item.downloads;
          } else {
            merged.set(key, item);
          }
        }
      }

      // 4. User-added catalogs (remote HTTPS or local JSON files)
      for (const cfg of userCatalogs) {
        if (skipNetwork && cfg.url) continue;
        const res = await loadExtraCatalog(cfg);
        sources.push(res.status);
        Object.assign(categories, res.categories);
        for (const item of res.plugins) {
          // User catalogs take precedence for matching names so private/org overrides work cleanly
          merged.set(item.name.toLowerCase(), item);
        }
      }

      const result: LoadedCatalog = {
        plugins: [...merged.values()],
        categories,
        sources,
        loadedAt: new Date().toISOString(),
      };

      // Only commit cache if not invalidated while in flight; never let an offline load downgrade a fresh online cache
      if (this.generation === gen) {
        const canReplace =
          !skipNetwork ||
          !this.cache ||
          this.cache.offlineOnly ||
          this.cache.cacheKey !== cacheKey ||
          Date.now() >= this.cache.expiresAt;
        if (canReplace) {
          this.cache = {
            data: result,
            expiresAt: Date.now() + 5 * 60_000,
            offlineOnly: skipNetwork,
            cacheKey,
          };
        }
      }
      return result;
    })();

    if (!forceRefresh) {
      if (skipNetwork) {
        this.inFlightOffline = { key: cacheKey, promise: run };
        run.finally(() => {
          if (this.inFlightOffline?.promise === run) this.inFlightOffline = null;
        });
      } else {
        this.inFlightOnline = { key: cacheKey, promise: run };
        run.finally(() => {
          if (this.inFlightOnline?.promise === run) this.inFlightOnline = null;
        });
      }
    }

    return run;
  }
}
