import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  CatalogService,
  DEFAULT_CATALOG_CDN_URL,
  DEFAULT_CATALOG_REPO,
  DEFAULT_GITHUB_SNAPSHOT_RAW_URL,
  DEFAULT_LEGACY_PUBLIC_CATALOG_URL,
  DEFAULT_PUBLIC_CATALOG_URL,
} from '../src/catalog/index.js';
import { checkSelfUpdate } from '../src/channels/index.js';
import { MarketService } from '../src/manager.js';
import { CN_NPM_REGISTRY, OFFICIAL_NPM_REGISTRY } from '../src/net/http.js';
import { checkPluginUpdates, installPlugin, resolveNpmTarballUrl } from '../src/plugins/installer.js';
import {
  buildCleanProdPackageJson,
  isMirrorSyncFallbackError,
  matchesBuiltinPreserve,
  matchesPreservePattern,
  resolveNpmInvocation,
} from '../src/plugins/swap.js';
import { defaultSettings, MarketStore } from '../src/store/index.js';
// @ts-expect-error ESM script module without .d.ts
import { fetchRemoteCatalog } from '../scripts/fetch-catalog.mjs';

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function writeFiles(root: string, files: Record<string, string>): void {
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(root, ...rel.split('/'));
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, 'utf8');
  }
}

function makeErrno(code: string, message: string): NodeJS.ErrnoException {
  const err = new Error(`${code}: ${message}`) as NodeJS.ErrnoException;
  err.code = code;
  return err;
}

afterEach(() => {
  delete process.env['AGY_MARKET_CATALOG_URL'];
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('1. Standalone Catalog Repository, Disk Cache & Live Refresh', () => {
  it('points default remote catalog endpoints to Yawanaika/agy-market-catalog with legacy fallback', () => {
    expect(DEFAULT_CATALOG_REPO).toBe('Yawanaika/agy-market-catalog');
    expect(DEFAULT_GITHUB_SNAPSHOT_RAW_URL).toBe(
      'https://raw.githubusercontent.com/Yawanaika/agy-market-catalog/main/plugins.json',
    );
    expect(DEFAULT_CATALOG_CDN_URL).toBe(
      'https://cdn.jsdelivr.net/gh/Yawanaika/agy-market-catalog@main/plugins.json',
    );
    expect(DEFAULT_PUBLIC_CATALOG_URL).toBe('https://yawanaika.github.io/agy-market-catalog/plugins.json');
    expect(DEFAULT_LEGACY_PUBLIC_CATALOG_URL).toBe('https://yawanaika.github.io/agy-market/plugins.json');
  });

  it('does not pollute live remote catalog with deleted/stale bundled snapshot plugins and persists catalog-cache.json', async () => {
    const root = makeTempDir('agy-cat-live-');
    const bundledSnap = path.join(root, 'bundled.json');
    const cachePath = path.join(root, 'data', 'catalog-cache.json');

    writeFiles(root, {
      'bundled.json': JSON.stringify({
        schema: 'agy-market/catalog/v1',
        generatedAt: '2026-01-01T00:00:00.000Z',
        count: 2,
        categories: { utility: { zh: '工具', en: 'Utility' } },
        plugins: [
          {
            id: 'zombie-plugin',
            name: 'zombie-plugin',
            owner: 'old',
            url: 'https://github.com/old/zombie-plugin',
            categories: ['utility'],
            description: { zh: '旧僵尸插件', en: 'Old zombie plugin' },
          },
          {
            id: 'evolved-plugin',
            name: 'evolved-plugin',
            owner: 'dev',
            url: 'https://github.com/dev/evolved-plugin',
            categories: ['utility'],
            description: { zh: '旧版简介', en: 'Old description' },
            version: '1.0.0',
          },
        ],
      }),
    });

    const freshTs = new Date().toISOString();
    const origFetch = globalThis.fetch;
    globalThis.fetch = (async () =>
      new Response(
        JSON.stringify({
          schema: 'agy-market/catalog/v1',
          generatedAt: freshTs,
          count: 2,
          categories: { utility: { zh: '工具', en: 'Utility' } },
          plugins: [
            {
              id: 'evolved-plugin',
              name: 'evolved-plugin',
              owner: 'dev',
              url: 'https://github.com/dev/evolved-plugin',
              categories: ['utility'],
              description: { zh: '新版简介', en: 'Updated fresh description' },
              version: '2.0.0',
            },
            {
              id: 'brand-new-daily',
              name: 'brand-new-daily',
              owner: 'daily',
              url: 'https://github.com/daily/brand-new-daily',
              categories: ['utility'],
              description: { zh: '今日新增', en: 'Added today' },
              version: '1.0.0',
            },
          ],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      )) as typeof fetch;

    try {
      const svc = new CatalogService({ cacheFilePath: cachePath });
      const settings = { ...defaultSettings(), enableNpmDiscovery: false };
      const live = await svc.load(settings, [], {
        skipNetwork: false,
        snapshotPath: bundledSnap,
        cacheFilePath: cachePath,
      });

      expect(live.offlineOnly).toBe(false);
      expect(live.generatedAt).toBe(freshTs);
      // Deleted plugin from bundled snapshot must NOT appear as a zombie when live fetch succeeds
      expect(live.plugins.some((p) => p.name === 'zombie-plugin')).toBe(false);
      // Fresh plugin and updated description must be present
      expect(live.plugins.some((p) => p.name === 'brand-new-daily')).toBe(true);
      const evolved = live.plugins.find((p) => p.name === 'evolved-plugin');
      expect(evolved?.description.en).toBe('Updated fresh description');
      expect(evolved?.version).toBe('2.0.0');
      // Disk cache must have been persisted
      expect(fs.existsSync(cachePath)).toBe(true);

      // Simulate MCP server restart: new CatalogService reading offline picks fresher catalog-cache.json over bundled snapshot
      const restartedSvc = new CatalogService({ cacheFilePath: cachePath });
      const offline = await restartedSvc.load(settings, [], {
        skipNetwork: true,
        snapshotPath: bundledSnap,
        cacheFilePath: cachePath,
      });
      expect(offline.offlineOnly).toBe(true);
      expect(offline.generatedAt).toBe(freshTs);
      expect(offline.plugins.some((p) => p.name === 'brand-new-daily')).toBe(true);
      expect(offline.plugins.some((p) => p.name === 'zombie-plugin')).toBe(false);
      expect(offline.sources.find((s) => s.id === 'github-sync')?.where).toBe('cached-snapshot');

      // If bundled snapshot is newer (e.g. right after upgrading agy-market), prefer bundled snapshot
      const futureTs = new Date(Date.now() + 86_400_000).toISOString();
      fs.writeFileSync(
        bundledSnap,
        JSON.stringify({
          schema: 'agy-market/catalog/v1',
          generatedAt: futureTs,
          count: 1,
          plugins: [
            {
              id: 'newer-bundled-plugin',
              name: 'newer-bundled-plugin',
              owner: 'new',
              url: 'https://github.com/new/newer-bundled-plugin',
              categories: ['utility'],
              description: { zh: '更新的内置快照', en: 'Newer bundled snapshot' },
            },
          ],
        }),
      );
      const upgradedSvc = new CatalogService({ cacheFilePath: cachePath });
      const upgradedOffline = await upgradedSvc.load(settings, [], {
        skipNetwork: true,
        snapshotPath: bundledSnap,
        cacheFilePath: cachePath,
      });
      expect(upgradedOffline.plugins.some((p) => p.name === 'newer-bundled-plugin')).toBe(true);
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it('skips stale mirror (>36h old) and selects fresher mirror candidate when available', async () => {
    const staleTs = new Date(Date.now() - 72 * 3_600_000).toISOString();
    const freshTs = new Date().toISOString();
    const origFetch = globalThis.fetch;
    let callIdx = 0;

    globalThis.fetch = (async () => {
      callIdx += 1;
      if (callIdx === 1) {
        return new Response(
          JSON.stringify({
            generatedAt: staleTs,
            plugins: [
              {
                id: 'stale-mirror-plug',
                name: 'stale-mirror-plug',
                owner: 'a',
                url: 'https://github.com/a/stale-mirror-plug',
                description: { zh: '旧镜像', en: 'Stale mirror' },
              },
            ],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response(
        JSON.stringify({
          generatedAt: freshTs,
          plugins: [
            {
              id: 'fresh-mirror-plug',
              name: 'fresh-mirror-plug',
              owner: 'b',
              url: 'https://github.com/b/fresh-mirror-plug',
              description: { zh: '新镜像', en: 'Fresh mirror' },
            },
          ],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }) as typeof fetch;

    try {
      const svc = new CatalogService();
      const res = await svc.load({ ...defaultSettings(), enableNpmDiscovery: false }, [], { skipNetwork: false });
      expect(callIdx).toBe(2);
      expect(res.generatedAt).toBe(freshTs);
      expect(res.plugins.some((p) => p.name === 'fresh-mirror-plug')).toBe(true);
      expect(res.plugins.some((p) => p.name === 'stale-mirror-plug')).toBe(false);
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it('reports catalogSyncedLive=false on skipNetwork snapshots and fetch-catalog.mjs handles fallback cleanly', async () => {
    const root = makeTempDir('agy-fetch-script-');
    const svc = new MarketService({
      dataDir: path.join(root, 'data'),
      pluginsDir: path.join(root, 'plugins'),
    });
    const snap = await svc.getSnapshot({ skipNetwork: true });
    expect(snap.catalogSyncedLive).toBe(false);

    // fetch-catalog.mjs fallback from 500 -> healthy secondary URL
    const outFile = path.join(root, 'fetched.json');
    const res = await fetchRemoteCatalog({
      outPath: outFile,
      urls: ['https://primary.invalid/plugins.json', 'https://secondary.invalid/plugins.json'],
      fetchImpl: async (u: string) => {
        if (u.includes('primary')) return new Response('err', { status: 500 });
        return new Response(
          JSON.stringify({ generatedAt: '2026-12-29T03:20:00.000Z', plugins: [{ id: 'p1', name: 'p1' }] }),
          { status: 200 },
        );
      },
    });
    expect(res.ok).toBe(true);
    expect(res.fallback).toBe(false);
    expect(res.count).toBe(1);
    expect(fs.existsSync(outFile)).toBe(true);

    // --allow-fallback keeps existing file if all remote URLs fail
    const fallbackRes = await fetchRemoteCatalog({
      outPath: outFile,
      urls: ['https://down.invalid/plugins.json'],
      allowFallback: true,
      fetchImpl: async () => new Response('down', { status: 503 }),
    });
    expect(fallbackRes.ok).toBe(true);
    expect(fallbackRes.fallback).toBe(true);
    expect(fallbackRes.count).toBe(1);
  });
});

describe('2. Issue #1 Fixes: Windows EBUSY/EPERM In-Place Sync, Local File Preservation & Mirror Fallback', () => {
  it('retries transient EBUSY/EPERM on whole-directory renameSync and completes swap', async () => {
    const root = makeTempDir('agy-win-retry-');
    const store = new MarketStore({ dataDir: path.join(root, 'data'), pluginsDir: path.join(root, 'plugins') });
    const srcV1 = path.join(root, 'src-v1');
    const srcV2 = path.join(root, 'src-v2');
    writeFiles(srcV1, {
      'plugin.json': JSON.stringify({ name: 'retry-plug', version: '1.0.0' }),
      'index.js': 'export const v = 1;\n',
    });
    writeFiles(srcV2, {
      'plugin.json': JSON.stringify({ name: 'retry-plug', version: '2.0.0' }),
      'index.js': 'export const v = 2;\n',
    });

    await installPlugin(store, { sourceKind: 'local', spec: srcV1 });

    let failCount = 0;
    const outcome = await installPlugin(store, {
      sourceKind: 'local',
      spec: srcV2,
      fsOps: {
        retryDelaysMs: [1, 1, 1],
        renameSync(oldPath, newPath) {
          if (failCount < 2) {
            failCount += 1;
            throw makeErrno(failCount === 1 ? 'EBUSY' : 'EPERM', `locked ${String(oldPath)}`);
          }
          return fs.renameSync(oldPath, newPath);
        },
      },
    });

    expect(failCount).toBe(2);
    expect(outcome.replaceMode).toBe('rename');
    expect(outcome.version).toBe('2.0.0');
    expect(fs.readFileSync(path.join(outcome.targetPath, 'index.js'), 'utf8')).toBe('export const v = 2;\n');
  });

  it('falls back to SHA-256 verified in-place per-file sync when whole-dir renameSync permanently fails with EPERM/EBUSY', async () => {
    const root = makeTempDir('agy-win-inplace-');
    const store = new MarketStore({ dataDir: path.join(root, 'data'), pluginsDir: path.join(root, 'plugins') });
    const srcV1 = path.join(root, 'src-v1');
    const srcV2 = path.join(root, 'src-v2');

    writeFiles(srcV1, {
      'plugin.json': JSON.stringify({ name: 'locked-plug', version: '1.0.0' }),
      'index.js': 'export const v = 1;\n',
      'unchanged.txt': 'same content\n',
      'legacy/obsolete.js': 'export const old = true;\n',
    });
    writeFiles(srcV2, {
      'plugin.json': JSON.stringify({ name: 'locked-plug', version: '2.0.0' }),
      'index.js': 'export const v = 2;\n',
      'unchanged.txt': 'same content\n',
      'lib/new-module.js': 'export const added = true;\n',
    });

    const first = await installPlugin(store, { sourceKind: 'local', spec: srcV1 });
    // User-created files inside plugin folder
    writeFiles(first.targetPath, {
      'memory/MEMORY.md': '# Personal memory\n',
      'rules/AGENTS.local.md': '# Local rule override\n',
    });

    const copiedTargets: string[] = [];
    const targetDir = first.targetPath;

    const updated = await installPlugin(store, {
      sourceKind: 'local',
      spec: srcV2,
      fsOps: {
        retryDelaysMs: [1, 1],
        renameSync(oldPath, newPath) {
          // Simulate Windows host watcher holding directory handle on targetDir (whole-dir & per-file rename blocked)
          if (String(oldPath) === targetDir || String(newPath).startsWith(targetDir)) {
            throw makeErrno('EPERM', `operation not permitted, rename '${String(oldPath)}' -> '${String(newPath)}'`);
          }
          return fs.renameSync(oldPath, newPath);
        },
        copyFileSync(src, dest) {
          copiedTargets.push(String(dest));
          return fs.copyFileSync(src, dest);
        },
      },
    });

    expect(updated.replaceMode).toBe('in-place');
    expect(updated.version).toBe('2.0.0');
    expect(fs.readFileSync(path.join(targetDir, 'index.js'), 'utf8')).toBe('export const v = 2;\n');
    expect(fs.readFileSync(path.join(targetDir, 'lib', 'new-module.js'), 'utf8')).toBe('export const added = true;\n');
    // Unchanged file must have been skipped (no copy/overwrite touch)
    expect(copiedTargets.some((p) => p.endsWith('unchanged.txt'))).toBe(false);
    // Obsolete v1 package file & empty dir must be pruned
    expect(fs.existsSync(path.join(targetDir, 'legacy', 'obsolete.js'))).toBe(false);
    expect(fs.existsSync(path.join(targetDir, 'legacy'))).toBe(false);
    // User files must remain intact
    expect(fs.readFileSync(path.join(targetDir, 'memory', 'MEMORY.md'), 'utf8')).toBe('# Personal memory\n');
    expect(fs.readFileSync(path.join(targetDir, 'rules', 'AGENTS.local.md'), 'utf8')).toBe('# Local rule override\n');
    expect(updated.preservedFiles).toContain('memory/MEMORY.md');
    expect(updated.preservedFiles).toContain('rules/AGENTS.local.md');
  });

  it('rolls back overwritten and newly created files if in-place sync fails mid-way', async () => {
    const root = makeTempDir('agy-win-rollback-');
    const store = new MarketStore({ dataDir: path.join(root, 'data'), pluginsDir: path.join(root, 'plugins') });
    const srcV1 = path.join(root, 'src-v1');
    const srcV2 = path.join(root, 'src-v2');

    writeFiles(srcV1, {
      'plugin.json': JSON.stringify({ name: 'rollback-plug', version: '1.0.0' }),
      'a-first.js': 'v1-a\n',
      'z-locked.node': 'v1-native\n',
    });
    writeFiles(srcV2, {
      'plugin.json': JSON.stringify({ name: 'rollback-plug', version: '2.0.0' }),
      'a-first.js': 'v2-a\n',
      'b-new/added.js': 'v2-added\n',
      'z-locked.node': 'v2-native\n',
    });

    const first = await installPlugin(store, { sourceKind: 'local', spec: srcV1 });
    const targetDir = first.targetPath;

    await expect(
      installPlugin(store, {
        sourceKind: 'local',
        spec: srcV2,
        fsOps: {
          retryDelaysMs: [1],
          renameSync(oldPath, newPath) {
            if (String(oldPath) === targetDir || String(newPath).endsWith('z-locked.node')) {
              throw makeErrno('EBUSY', 'resource busy');
            }
            return fs.renameSync(oldPath, newPath);
          },
          copyFileSync(src, dest) {
            if (String(dest).endsWith('z-locked.node')) {
              throw makeErrno('EBUSY', 'locked native binary');
            }
            return fs.copyFileSync(src, dest);
          },
          writeFileSync(file, data) {
            if (String(file).endsWith('z-locked.node')) {
              throw makeErrno('EBUSY', 'locked native binary');
            }
            return fs.writeFileSync(file, data as string | Uint8Array);
          },
        },
      }),
    ).rejects.toThrow(/rolled back/i);

    // Every v1 file must be restored and v2 new files/dirs cleaned up
    expect(fs.readFileSync(path.join(targetDir, 'a-first.js'), 'utf8')).toBe('v1-a\n');
    expect(fs.readFileSync(path.join(targetDir, 'z-locked.node'), 'utf8')).toBe('v1-native\n');
    expect(JSON.parse(fs.readFileSync(path.join(targetDir, 'plugin.json'), 'utf8')).version).toBe('1.0.0');
    expect(fs.existsSync(path.join(targetDir, 'b-new', 'added.js'))).toBe(false);
    expect(fs.existsSync(path.join(targetDir, 'b-new'))).toBe(false);
  });

  it('preserves user/local files (builtin rules, manifest diff, declared preserve & .agymarketpreserve) during whole-dir swap', async () => {
    const root = makeTempDir('agy-preserve-');
    const store = new MarketStore({ dataDir: path.join(root, 'data'), pluginsDir: path.join(root, 'plugins') });
    const srcV1 = path.join(root, 'src-v1');
    const srcV2 = path.join(root, 'src-v2');

    writeFiles(srcV1, {
      'plugin.json': JSON.stringify({
        name: 'mem-plug',
        version: '1.0.0',
        preserve: ['state/user-prefs.json'],
      }),
      'index.js': 'v1\n',
      'obsolete-v1.js': 'remove me\n',
      'memory/MEMORY.example.md': 'example v1\n',
      '.env.example': 'KEY=example-v1\n',
      'ui/theme.css': '/* default v1 */\n',
    });

    writeFiles(srcV2, {
      'plugin.json': JSON.stringify({
        name: 'mem-plug',
        version: '2.0.0',
        preserve: ['state/user-prefs.json'],
      }),
      'index.js': 'v2\n',
      'memory/MEMORY.example.md': 'example v2\n',
      '.env.example': 'KEY=example-v2\n',
      'ui/theme.css': '/* default v2 */\n',
    });

    const first = await installPlugin(store, { sourceKind: 'local', spec: srcV1 });
    // User creates local files and patches ui/theme.css listed in .agymarketpreserve
    writeFiles(first.targetPath, {
      'memory/MEMORY.md': '# User memory data\n',
      'rules/AGENTS.local.md': '# Local rules\n',
      '.env': 'SECRET_TOKEN=keep-me\n',
      'state/user-prefs.json': '{"theme":"nord"}\n',
      'custom-notes/local-note.txt': 'created after install\n',
      '.agymarketpreserve': '# Keep my custom dashboard CSS patch\nui/theme.css\n',
      'ui/theme.css': '/* my custom user CSS patch */\n',
    });

    const updated = await installPlugin(store, { sourceKind: 'local', spec: srcV2 });
    expect(updated.replaceMode).toBe('rename');
    expect(updated.version).toBe('2.0.0');

    // Package updates applied & obsolete v1 package file removed
    expect(fs.readFileSync(path.join(updated.targetPath, 'index.js'), 'utf8')).toBe('v2\n');
    expect(fs.readFileSync(path.join(updated.targetPath, 'memory', 'MEMORY.example.md'), 'utf8')).toBe('example v2\n');
    expect(fs.readFileSync(path.join(updated.targetPath, '.env.example'), 'utf8')).toBe('KEY=example-v2\n');
    expect(fs.existsSync(path.join(updated.targetPath, 'obsolete-v1.js'))).toBe(false);

    // All user/local files preserved
    expect(fs.readFileSync(path.join(updated.targetPath, 'memory', 'MEMORY.md'), 'utf8')).toBe('# User memory data\n');
    expect(fs.readFileSync(path.join(updated.targetPath, 'rules', 'AGENTS.local.md'), 'utf8')).toBe('# Local rules\n');
    expect(fs.readFileSync(path.join(updated.targetPath, '.env'), 'utf8')).toBe('SECRET_TOKEN=keep-me\n');
    expect(fs.readFileSync(path.join(updated.targetPath, 'state', 'user-prefs.json'), 'utf8')).toBe('{"theme":"nord"}\n');
    expect(fs.readFileSync(path.join(updated.targetPath, 'custom-notes', 'local-note.txt'), 'utf8')).toBe(
      'created after install\n',
    );
    expect(fs.readFileSync(path.join(updated.targetPath, 'ui', 'theme.css'), 'utf8')).toBe(
      '/* my custom user CSS patch */\n',
    );

    // Builtin preserve helper edge cases
    expect(matchesBuiltinPreserve('memory/MEMORY.md')).toBe(true);
    expect(matchesBuiltinPreserve('memory/MEMORY.example.md')).toBe(false);
    expect(matchesBuiltinPreserve('.env')).toBe(true);
    expect(matchesBuiltinPreserve('.env.example')).toBe(false);
    expect(matchesBuiltinPreserve('rules/AGENTS.local.md')).toBe(true);
    expect(matchesPreservePattern('data/nested/a.json', 'data/**')).toBe(true);
    expect(matchesPreservePattern('../escape', '../escape')).toBe(false);
  });

  it('falls back from CN npmmirror to registry.npmjs.org on 404/ETARGET in resolve, install, update check & self-update', async () => {
    const requestedUrls: string[] = [];
    const allowTestUrl = async (u: string) => new URL(u);

    // 1. resolveNpmTarballUrl under region=cn when npmmirror returns 404 or misses new version
    const resolved = await resolveNpmTarballUrl(
      'agy-market@1.2.1',
      { ...defaultSettings(), region: 'cn' },
      {
        urlValidator: allowTestUrl,
        fetchImpl: async (input) => {
          const url = String(input);
          requestedUrls.push(url);
          if (url.startsWith(CN_NPM_REGISTRY)) {
            return new Response(
              JSON.stringify({
                'dist-tags': { latest: '1.2.0' },
                versions: { '1.2.0': { version: '1.2.0', dist: { tarball: 'https://registry.npmmirror.com/t.tgz' } } },
              }),
              { status: 200 },
            );
          }
          return new Response(
            JSON.stringify({
              'dist-tags': { latest: '1.2.1' },
              versions: {
                '1.2.1': {
                  version: '1.2.1',
                  dist: { tarball: 'https://registry.npmjs.org/agy-market/-/agy-market-1.2.1.tgz' },
                },
              },
            }),
            { status: 200 },
          );
        },
      },
    );
    expect(resolved.usedOfficialFallback).toBe(true);
    expect(resolved.registryUsed).toBe(OFFICIAL_NPM_REGISTRY);
    expect(resolved.version).toBe('1.2.1');
    expect(requestedUrls[0]).toContain(CN_NPM_REGISTRY);
    expect(requestedUrls[1]).toContain(OFFICIAL_NPM_REGISTRY);

    // Custom npmRegistry must NOT silently bypass to registry.npmjs.org
    await expect(
      resolveNpmTarballUrl(
        'private-pkg@1.0.0',
        { ...defaultSettings(), region: 'cn', npmRegistry: 'https://1.1.1.1' },
        {
          urlValidator: allowTestUrl,
          fetchImpl: async () => new Response('Not Found', { status: 404 }),
        },
      ),
    ).rejects.toThrow(/HTTP 404/);

    // 2. checkPluginUpdates & checkSelfUpdate mirror 404 fallback to registry.npmjs.org
    const root = makeTempDir('agy-mirror-check-');
    const store = new MarketStore({ dataDir: path.join(root, 'data'), pluginsDir: path.join(root, 'plugins') });
    store.patchSettings({ region: 'cn' });

    const updates = await checkPluginUpdates(
      store,
      [
        {
          dir: 'demo-plug',
          name: 'demo-plug',
          displayName: 'Demo',
          version: '1.0.0',
          description: '',
          path: path.join(root, 'plugins', 'demo-plug'),
          isSymlink: false,
          managedByMarket: true,
          isSelf: false,
          npm: 'demo-plug',
          components: { skills: [], rules: [], agents: [], hooks: false, mcpServers: [], hasLogo: false, hasMcpApp: false },
          capabilities: [],
          capabilityRedLines: [],
          issues: [],
        },
      ],
      {
        fetchImpl: async (input) => {
          const url = String(input);
          if (url.startsWith(CN_NPM_REGISTRY)) return new Response('Not Found', { status: 404 });
          return new Response(JSON.stringify({ 'dist-tags': { latest: '1.1.0' } }), { status: 200 });
        },
      },
    );
    expect(updates).toHaveLength(1);
    expect(updates[0]?.latestVersion).toBe('1.1.0');
    expect(updates[0]?.updateAvailable).toBe(true);

    const selfUpd = await checkSelfUpdate({
      currentVersion: '1.2.0',
      settings: { ...defaultSettings(), region: 'cn' },
      pluginsDir: path.join(root, 'plugins'),
      fetchImpl: async (input) => {
        const url = String(input);
        if (url.startsWith(CN_NPM_REGISTRY)) return new Response('Not Found', { status: 404 });
        return new Response(JSON.stringify({ 'dist-tags': { latest: '1.2.1' } }), { status: 200 });
      },
    });
    expect(selfUpd.source).toBe('npm');
    expect(selfUpd.latestVersion).toBe('1.2.1');
    expect(selfUpd.updateAvailable).toBe(true);
  });

  it('prefers bundled npm-cli.js, strips devDependencies during npm install, and retries ETARGET against registry.npmjs.org', async () => {
    // 1. resolveNpmInvocation unit tests (Windows & POSIX)
    const winBundled = resolveNpmInvocation({
      execPath: 'C:\\Program Files\\nodejs\\node.exe',
      platform: 'win32',
      existsSync: (p) => p.includes('npm-cli.js'),
    });
    expect(winBundled.bundled).toBe(true);
    expect(winBundled.shell).toBe(false);
    expect(winBundled.cmd).toBe('C:\\Program Files\\nodejs\\node.exe');
    expect(winBundled.prefixArgs[0]).toMatch(/npm-cli\.js$/);

    const winFallback = resolveNpmInvocation({
      execPath: 'C:\\Program Files\\nodejs\\node.exe',
      platform: 'win32',
      existsSync: () => false,
    });
    expect(winFallback.bundled).toBe(false);
    expect(winFallback.cmd).toBe('npm.cmd');
    expect(winFallback.shell).toBe(true);

    // 2. buildCleanProdPackageJson strips devDependencies & scripts (when allowScripts=false)
    const clean = buildCleanProdPackageJson(
      {
        name: 'demo',
        version: '1.0.0',
        dependencies: { 'agy-plugin-kit': '^1.2.2' },
        devDependencies: { vitest: '^5.1.2', typescript: '^5.8.3' },
        scripts: { postinstall: 'echo evil' },
      },
      false,
    );
    expect(clean['dependencies']).toEqual({ 'agy-plugin-kit': '^1.2.2' });
    expect(clean['devDependencies']).toBeUndefined();
    expect(clean['scripts']).toBeUndefined();
    expect(isMirrorSyncFallbackError('npm error code ETARGET\nnpm error notarget No matching version found for agy-plugin-kit@^1.2.2.')).toBe(
      true,
    );

    // 3. End-to-end installPlugin dependency installation under region=cn:
    //    - verifies devDependencies stripped & package-lock.json stashed during npm install
    //    - verifies ETARGET from npmmirror triggers retry against registry.npmjs.org
    //    - verifies original package.json & package-lock.json are restored afterwards
    const root = makeTempDir('agy-npm-deps-');
    const store = new MarketStore({ dataDir: path.join(root, 'data'), pluginsDir: path.join(root, 'plugins') });
    store.patchSettings({ region: 'cn' });

    const srcDir = path.join(root, 'src-deps');
    const origPkg = {
      name: 'deps-plug',
      version: '1.2.1',
      homepage: 'https://github.com/example/deps-plug',
      dependencies: { 'agy-plugin-kit': '^1.2.2' },
      devDependencies: { vitest: '^5.1.2' },
    };
    writeFiles(srcDir, {
      'plugin.json': JSON.stringify({ name: 'deps-plug', version: '1.2.1' }),
      'package.json': JSON.stringify(origPkg, null, 2),
      'package-lock.json': JSON.stringify({ name: 'deps-plug', lockfileVersion: 3 }),
      'index.js': 'export const ok = true;\n',
    });

    const npmCalls: Array<{ args: string[]; seenDevDeps: unknown; lockPresent: boolean }> = [];
    const outcome = await installPlugin(store, {
      sourceKind: 'local',
      spec: srcDir,
      runNpmCmd: async (_cmd, args, cwd) => {
        const curPkg = JSON.parse(fs.readFileSync(path.join(cwd, 'package.json'), 'utf8')) as Record<string, unknown>;
        const lockPresent = fs.existsSync(path.join(cwd, 'package-lock.json'));
        npmCalls.push({ args, seenDevDeps: curPkg['devDependencies'], lockPresent });

        if (args.includes(`--registry=${CN_NPM_REGISTRY}`)) {
          // Leave a partial node_modules to verify cleanup before fallback retry
          fs.mkdirSync(path.join(cwd, 'node_modules', 'partial'), { recursive: true });
          return {
            ok: false,
            code: 1,
            stdout: '',
            stderr: 'npm error code ETARGET\nnpm error notarget No matching version found for agy-plugin-kit@^1.2.2.',
          };
        }
        // Verify partial node_modules was cleaned before retry
        expect(fs.existsSync(path.join(cwd, 'node_modules', 'partial'))).toBe(false);
        fs.mkdirSync(path.join(cwd, 'node_modules', 'agy-plugin-kit'), { recursive: true });
        fs.writeFileSync(path.join(cwd, 'node_modules', 'agy-plugin-kit', 'index.js'), 'export {};\n');
        return { ok: true, code: 0, stdout: 'added 1 package', stderr: '' };
      },
    });

    expect(npmCalls).toHaveLength(2);
    expect(npmCalls[0]?.args).toContain(`--registry=${CN_NPM_REGISTRY}`);
    expect(npmCalls[0]?.args).toContain('--no-package-lock');
    expect(npmCalls[0]?.seenDevDeps).toBeUndefined();
    expect(npmCalls[0]?.lockPresent).toBe(false);
    expect(npmCalls[1]?.args).toContain(`--registry=${OFFICIAL_NPM_REGISTRY}`);

    // Original package.json & package-lock.json must be restored in the final installed plugin
    const installedPkg = JSON.parse(fs.readFileSync(path.join(outcome.targetPath, 'package.json'), 'utf8'));
    expect(installedPkg.homepage).toBe('https://github.com/example/deps-plug');
    expect(installedPkg.devDependencies).toEqual({ vitest: '^5.1.2' });
    expect(fs.existsSync(path.join(outcome.targetPath, 'package-lock.json'))).toBe(true);
    expect(fs.existsSync(path.join(outcome.targetPath, 'node_modules', 'agy-plugin-kit', 'index.js'))).toBe(true);
  });
});
