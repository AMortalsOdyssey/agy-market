#!/usr/bin/env node
/**
 * Fetch the latest daily synced plugin catalog from the standalone
 * `Yawanaika/agy-market-catalog` repository (raw / jsDelivr / GitHub Pages).
 *
 * Usage:
 *   node scripts/fetch-catalog.mjs --out data/catalog-snapshot.json
 *   node scripts/fetch-catalog.mjs --out data/catalog-snapshot.json --allow-fallback
 *   node scripts/fetch-catalog.mjs --url https://... --out data/catalog-snapshot.json
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');

export const DEFAULT_CATALOG_URLS = [
  'https://raw.githubusercontent.com/Yawanaika/agy-market-catalog/main/plugins.json',
  'https://cdn.jsdelivr.net/gh/Yawanaika/agy-market-catalog@main/plugins.json',
  'https://yawanaika.github.io/agy-market-catalog/plugins.json',
];

function parseFlag(argv, flag) {
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === flag && argv[i + 1] && !argv[i + 1].startsWith('--')) return argv[i + 1];
    if (argv[i].startsWith(`${flag}=`)) return argv[i].slice(flag.length + 1);
  }
  return undefined;
}

export async function fetchRemoteCatalog({
  outPath = path.join(ROOT, 'data', 'catalog-snapshot.json'),
  urls,
  timeoutMs = 20_000,
  allowFallback = false,
  fetchImpl = globalThis.fetch,
} = {}) {
  const envUrl = process.env['AGY_MARKET_CATALOG_URL']?.trim();
  const candidates = urls && urls.length > 0
    ? urls
    : [
        ...(envUrl ? [envUrl] : []),
        ...DEFAULT_CATALOG_URLS,
      ];

  let lastErr = 'No catalog URLs provided';
  for (const url of candidates) {
    try {
      const res = await fetchImpl(url, {
        headers: {
          Accept: 'application/json',
          'Cache-Control': 'no-cache',
          'User-Agent': 'agy-market-fetch-catalog/1.0.0',
        },
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!res.ok) {
        lastErr = `HTTP ${res.status} (${url})`;
        continue;
      }
      const text = await res.text();
      const doc = JSON.parse(text);
      if (!doc || typeof doc !== 'object' || !Array.isArray(doc.plugins) || doc.plugins.length === 0) {
        lastErr = `Empty or invalid catalog JSON (${url})`;
        continue;
      }
      const resolvedOut = path.resolve(outPath);
      fs.mkdirSync(path.dirname(resolvedOut), { recursive: true });
      const tmp = `${resolvedOut}.tmp.${process.pid}`;
      fs.writeFileSync(tmp, `${JSON.stringify(doc, null, 2)}\n`, 'utf8');
      fs.renameSync(tmp, resolvedOut);
      return {
        ok: true,
        fallback: false,
        urlUsed: url,
        outPath: resolvedOut,
        count: doc.plugins.length,
        generatedAt: typeof doc.generatedAt === 'string' ? doc.generatedAt : null,
      };
    } catch (err) {
      lastErr = `${err instanceof Error ? err.message : String(err)} (${url})`;
    }
  }

  const resolvedOut = path.resolve(outPath);
  if (allowFallback && fs.existsSync(resolvedOut)) {
    const existing = JSON.parse(fs.readFileSync(resolvedOut, 'utf8'));
    if (Array.isArray(existing?.plugins) && existing.plugins.length > 0) {
      return {
        ok: true,
        fallback: true,
        urlUsed: null,
        outPath: resolvedOut,
        count: existing.plugins.length,
        generatedAt: typeof existing.generatedAt === 'string' ? existing.generatedAt : null,
        error: lastErr,
      };
    }
  }

  throw new Error(`Failed to fetch catalog from all sources: ${lastErr}`);
}

const isEntrypoint =
  process.argv[1] &&
  fs.realpathSync(path.resolve(process.argv[1])) === fs.realpathSync(path.resolve(__filename));

if (isEntrypoint) {
  const argv = process.argv.slice(2);
  const outArg = parseFlag(argv, '--out');
  const urlArg = parseFlag(argv, '--url');
  const allowFallback = argv.includes('--allow-fallback');

  fetchRemoteCatalog({
    outPath: outArg ?? path.join(ROOT, 'data', 'catalog-snapshot.json'),
    urls: urlArg ? [urlArg] : undefined,
    allowFallback,
  })
    .then((res) => {
      if (res.fallback) {
        console.warn(
          `[fetch-catalog] Warning: remote catalog unavailable (${res.error}); kept existing ${res.outPath} (${res.count} plugins)`,
        );
      } else {
        console.log(
          `[fetch-catalog] Fetched ${res.count} plugins (generatedAt=${res.generatedAt ?? 'unknown'}) from ${res.urlUsed} -> ${res.outPath}`,
        );
      }
    })
    .catch((err) => {
      console.error('[fetch-catalog] Error:', err instanceof Error ? err.message : String(err));
      process.exit(1);
    });
}
