import { createHash, randomBytes } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { writeJsonAtomic } from 'agy-plugin-kit/io';
import { parseJsonc } from './inventory.js';

export const DEFAULT_RENAME_RETRY_DELAYS_MS = [60, 120, 240, 400, 600] as const;

const LOCK_ERROR_CODES = new Set(['EBUSY', 'EPERM', 'EACCES', 'ENOTEMPTY']);
const MAX_PRESERVE_PATTERNS = 64;
const MAX_PATTERN_LEN = 256;

const ENV_TEMPLATE_RE = /^\.env(?:\.[^/]+)?\.(?:example|sample|template|dist)$/i;
const EXAMPLE_OR_SAMPLE_RE = /\.(?:example|sample|template)(?:\.[^./]+)?$/i;

export interface SwapFsOps {
  renameSync?: typeof fs.renameSync;
  copyFileSync?: typeof fs.copyFileSync;
  writeFileSync?: typeof fs.writeFileSync;
  unlinkSync?: typeof fs.unlinkSync;
  retryDelaysMs?: readonly number[];
}

export interface InstalledFileManifest {
  version: 1;
  pluginDir: string;
  updatedAt: string;
  /** Package-shipped regular files excluding node_modules/ (POSIX relative paths). */
  packageFiles: string[];
  /** All installed regular files including node_modules/ (POSIX relative paths). */
  allFiles: string[];
}

export interface PreserveConfig {
  /** Plugin-declared preserve rules (apply to files absent from new bundle). */
  declaredPatterns: string[];
  /** User-authored .agymarketpreserve rules (apply even when new bundle ships a default copy). */
  userOverridePatterns: string[];
}

export interface InPlaceSyncResult {
  filesCopied: number;
  filesSkippedUnchanged: number;
  filesPruned: number;
  preservedFiles: string[];
  warnings: string[];
}

export function isLockError(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException | null | undefined)?.code;
  return typeof code === 'string' && LOCK_ERROR_CODES.has(code);
}

function sleep(ms: number): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve) => {
    const t = setTimeout(resolve, ms);
    t.unref?.();
  });
}

export function normalizeRelPosix(rel: string): string {
  return rel.replace(/\\/g, '/').replace(/^\/+/, '').replace(/\/+$/, '');
}

export function sha256File(filePath: string): string {
  return createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

export async function renameWithRetryAsync(
  src: string,
  dest: string,
  opts?: { renameSync?: typeof fs.renameSync; retryDelaysMs?: readonly number[] },
): Promise<void> {
  const doRename = opts?.renameSync ?? fs.renameSync;
  const delays = opts?.retryDelaysMs ?? DEFAULT_RENAME_RETRY_DELAYS_MS;
  let lastErr: unknown;
  for (let attempt = 0; attempt <= delays.length; attempt += 1) {
    try {
      doRename(src, dest);
      return;
    } catch (err) {
      lastErr = err;
      if (!isLockError(err) || attempt >= delays.length) {
        throw err;
      }
      await sleep(delays[attempt]!);
    }
  }
  throw lastErr;
}

export async function removePathBestEffort(
  target: string,
  opts?: { retryDelaysMs?: readonly number[] },
): Promise<boolean> {
  let st: fs.Stats;
  try {
    st = fs.lstatSync(target);
  } catch {
    return true;
  }
  const delays = opts?.retryDelaysMs ?? [60, 150, 300];
  for (let attempt = 0; attempt <= delays.length; attempt += 1) {
    try {
      if (st.isSymbolicLink() || st.isFile()) {
        fs.unlinkSync(target);
      } else {
        fs.rmSync(target, { recursive: true, force: true, maxRetries: 2, retryDelay: 50 });
      }
      return true;
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') return true;
      if (!isLockError(err) || attempt >= delays.length) {
        return false;
      }
      await sleep(delays[attempt]!);
    }
  }
  return false;
}

export function isSafePreservePattern(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > MAX_PATTERN_LEN) return false;
  if (trimmed.includes('\0')) return false;
  if (trimmed.startsWith('/') || trimmed.startsWith('\\') || /^[a-zA-Z]:/.test(trimmed)) return false;
  if (/(^|[\\/])\.\.([\\/]|$)/.test(trimmed)) return false;
  return true;
}

export function matchesPreservePattern(relPosix: string, rawPattern: string): boolean {
  const rel = normalizeRelPosix(relPosix);
  const pat = rawPattern.trim().replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\/+/, '');
  if (!rel || !pat || !isSafePreservePattern(pat)) return false;

  // Directory prefix syntax: "memory/entries/" or "memory/entries/**"
  if (pat.endsWith('/')) {
    const prefix = pat.slice(0, -1).toLowerCase();
    const relLower = rel.toLowerCase();
    return relLower === prefix || relLower.startsWith(`${prefix}/`);
  }
  if (pat.endsWith('/**')) {
    const prefix = pat.slice(0, -3).toLowerCase();
    const relLower = rel.toLowerCase();
    return relLower === prefix || relLower.startsWith(`${prefix}/`);
  }

  // Build bounded glob regex without backtracking hazards
  const hasSlash = pat.includes('/');
  const target = hasSlash ? rel : path.posix.basename(rel);
  const escaped = pat
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*\*/g, '::GLOBSTAR::')
    .replace(/\*/g, '[^/]*')
    .replace(/\?/g, '[^/]')
    .replace(/::GLOBSTAR::/g, '.*');
  const re = new RegExp(`^${escaped}$`, 'i');
  if (re.test(target)) return true;

  // Allow plain directory path without trailing slash (e.g. "user-data" matching "user-data/foo.json")
  if (!pat.includes('*') && !pat.includes('?')) {
    const prefix = pat.toLowerCase();
    return rel.toLowerCase().startsWith(`${prefix}/`);
  }
  return false;
}

/**
 * Built-in user/local file preserve conventions for plugin directories:
 * - `.agymarketpreserve`
 * - `*.local` / `*.local.*` anywhere (e.g. `rules/AGENTS.local.md`, `config.local.json`, `.env.local`)
 * - `.env` and `.env.*` (excluding `.env.example`/`.sample`/`.template`/`.dist`)
 * - `memory/MEMORY.md`, `memory/MEMORY.*.md`, `memory/entries/**`, `memory/sessions/**`, `memory/db/**`
 *   (excluding `*.example.*` / `*.sample.*`)
 * - `user-data/**`, `local-data/**`
 */
export function matchesBuiltinPreserve(relPosix: string): boolean {
  const rel = normalizeRelPosix(relPosix);
  if (!rel) return false;
  const lower = rel.toLowerCase();
  const base = path.posix.basename(lower);

  if (lower === '.agymarketpreserve') return true;
  if (base.endsWith('.local') || base.includes('.local.')) return true;

  if ((base === '.env' || base.startsWith('.env.')) && !ENV_TEMPLATE_RE.test(base)) {
    return true;
  }

  if (lower.startsWith('memory/')) {
    if (EXAMPLE_OR_SAMPLE_RE.test(base)) return false;
    if (
      lower === 'memory/memory.md' ||
      /^memory\/memory\.[^/]+\.md$/i.test(lower) ||
      lower.startsWith('memory/entries/') ||
      lower.startsWith('memory/sessions/') ||
      lower.startsWith('memory/db/')
    ) {
      return true;
    }
  }

  if (lower.startsWith('user-data/') || lower.startsWith('local-data/')) {
    return true;
  }

  return false;
}

function readDeclaredPatternsFromDir(dir: string): string[] {
  const patterns: string[] = [];
  const pushAll = (val: unknown) => {
    if (!Array.isArray(val)) return;
    for (const item of val) {
      if (typeof item !== 'string') continue;
      const clean = item.trim();
      if (clean && isSafePreservePattern(clean) && !patterns.includes(clean)) {
        patterns.push(clean);
        if (patterns.length >= MAX_PRESERVE_PATTERNS) return;
      }
    }
  };

  try {
    const manifestFile = path.join(dir, 'plugin.json');
    if (fs.existsSync(manifestFile)) {
      const parsed = parseJsonc(fs.readFileSync(manifestFile, 'utf8'));
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        const rec = parsed as Record<string, unknown>;
        pushAll(rec['preserve']);
        pushAll(rec['userFiles']);
      }
    }
  } catch {
    // ignore malformed manifest
  }

  try {
    const pkgFile = path.join(dir, 'package.json');
    if (fs.existsSync(pkgFile)) {
      const pkg = JSON.parse(fs.readFileSync(pkgFile, 'utf8')) as {
        agyMarket?: { preserve?: unknown; userFiles?: unknown };
      };
      pushAll(pkg?.agyMarket?.preserve);
      pushAll(pkg?.agyMarket?.userFiles);
    }
  } catch {
    // ignore malformed package.json
  }

  return patterns;
}

function readUserPreserveFile(dir: string): string[] {
  const preserveFile = path.join(dir, '.agymarketpreserve');
  try {
    const st = fs.lstatSync(preserveFile);
    if (!st.isFile() || st.size > 64 * 1024) return [];
    const lines = fs.readFileSync(preserveFile, 'utf8').split(/\r?\n/);
    const out: string[] = [];
    for (const raw of lines) {
      const trimmed = raw.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      if (isSafePreservePattern(trimmed) && !out.includes(trimmed)) {
        out.push(trimmed);
        if (out.length >= MAX_PRESERVE_PATTERNS) break;
      }
    }
    return out;
  } catch {
    return [];
  }
}

export function collectPreserveConfig(existingDir: string | null, newDir: string): PreserveConfig {
  const declared = new Set<string>();
  if (existingDir && fs.existsSync(existingDir)) {
    for (const p of readDeclaredPatternsFromDir(existingDir)) declared.add(p);
  }
  if (fs.existsSync(newDir)) {
    for (const p of readDeclaredPatternsFromDir(newDir)) declared.add(p);
  }
  const userOverridePatterns =
    existingDir && fs.existsSync(existingDir) ? readUserPreserveFile(existingDir) : [];

  return {
    declaredPatterns: [...declared].slice(0, MAX_PRESERVE_PATTERNS),
    userOverridePatterns,
  };
}

export function isUserOverridePreserved(relPosix: string, cfg: PreserveConfig): boolean {
  const rel = normalizeRelPosix(relPosix);
  if (rel.toLowerCase() === '.agymarketpreserve') return true;
  return cfg.userOverridePatterns.some((pat) => matchesPreservePattern(rel, pat));
}

export function isProtectedUserFile(relPosix: string, cfg: PreserveConfig): boolean {
  return (
    matchesBuiltinPreserve(relPosix) ||
    cfg.declaredPatterns.some((pat) => matchesPreservePattern(relPosix, pat)) ||
    isUserOverridePreserved(relPosix, cfg)
  );
}

/**
 * List all regular files inside `rootDir` (POSIX relative paths), skipping symlinks and excluded top-level dirs.
 */
export function listRegularFilesSafe(
  rootDir: string,
  opts?: { excludeTopDirs?: ReadonlySet<string> },
): string[] {
  const realRoot = fs.realpathSync(rootDir);
  const results: string[] = [];
  const stack: Array<{ abs: string; rel: string }> = [{ abs: rootDir, rel: '' }];

  while (stack.length > 0) {
    const current = stack.pop()!;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(current.abs, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      const rel = current.rel ? `${current.rel}/${entry.name}` : entry.name;
      if (!current.rel && opts?.excludeTopDirs?.has(entry.name)) {
        continue;
      }
      const full = path.join(current.abs, entry.name);
      let st: fs.Stats;
      try {
        st = fs.lstatSync(full);
      } catch {
        continue;
      }
      if (st.isSymbolicLink()) continue;
      let real: string;
      try {
        real = fs.realpathSync(full);
      } catch {
        continue;
      }
      if (real !== realRoot && !real.startsWith(`${realRoot}${path.sep}`)) continue;
      if (st.isDirectory()) {
        stack.push({ abs: full, rel });
      } else if (st.isFile()) {
        results.push(rel);
      }
    }
  }

  results.sort();
  return results;
}

function manifestFilePath(dataDir: string, dirName: string): string {
  return path.join(dataDir, 'manifests', `${dirName}.json`);
}

export function loadInstalledManifest(dataDir: string, dirName: string): InstalledFileManifest | null {
  const filePath = manifestFilePath(dataDir, dirName);
  if (!fs.existsSync(filePath)) return null;
  try {
    const raw = JSON.parse(fs.readFileSync(filePath, 'utf8')) as Partial<InstalledFileManifest>;
    if (raw?.version !== 1 || !Array.isArray(raw.packageFiles) || !Array.isArray(raw.allFiles)) {
      return null;
    }
    return {
      version: 1,
      pluginDir: typeof raw.pluginDir === 'string' ? raw.pluginDir : dirName,
      updatedAt: typeof raw.updatedAt === 'string' ? raw.updatedAt : new Date().toISOString(),
      packageFiles: raw.packageFiles.filter((f): f is string => typeof f === 'string'),
      allFiles: raw.allFiles.filter((f): f is string => typeof f === 'string'),
    };
  } catch {
    return null;
  }
}

export function saveInstalledManifest(
  dataDir: string,
  dirName: string,
  packageFiles: string[],
  allFiles: string[],
): void {
  try {
    const doc: InstalledFileManifest = {
      version: 1,
      pluginDir: dirName,
      updatedAt: new Date().toISOString(),
      packageFiles,
      allFiles,
    };
    writeJsonAtomic(manifestFilePath(dataDir, dirName), doc);
  } catch {
    // Non-fatal
  }
}

export function removeInstalledManifest(dataDir: string, dirName: string): void {
  try {
    fs.rmSync(manifestFilePath(dataDir, dirName), { force: true });
  } catch {
    // ignore
  }
}

function assertSafeDestPathNoSymlinks(rootDir: string, relPosix: string): string {
  const parts = normalizeRelPosix(relPosix).split('/').filter(Boolean);
  if (parts.length === 0 || parts.some((p) => p === '.' || p === '..')) {
    throw new Error(`Unsafe relative path: "${relPosix}"`);
  }
  const realRoot = fs.realpathSync(rootDir);
  let cur = realRoot;
  for (const seg of parts) {
    cur = path.join(cur, seg);
    try {
      const st = fs.lstatSync(cur);
      if (st.isSymbolicLink()) {
        throw new Error(`Refusing to write through symlink inside plugin directory: ${relPosix}`);
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') {
        throw err;
      }
      // Remaining segments do not exist yet
      break;
    }
  }
  const dest = path.resolve(realRoot, ...parts);
  if (dest !== realRoot && !dest.startsWith(`${realRoot}${path.sep}`)) {
    throw new Error(`Destination path escaped plugin root: ${relPosix}`);
  }
  return dest;
}

/**
 * Restore user/local files from `backupDir` into `targetDir` after a whole-directory rename swap.
 * Preserves:
 * 1. Files matching `.agymarketpreserve` (even if present in the new bundle).
 * 2. Files absent from the new bundle that match built-in user-data conventions, plugin-declared `preserve` rules,
 *    OR were absent from the previously installed package manifest (i.e. created locally after install).
 */
export function restorePreservedFilesFromBackup(opts: {
  backupDir: string;
  targetDir: string;
  newPackageFiles: ReadonlySet<string>;
  prevManifest: InstalledFileManifest | null;
  preserveConfig: PreserveConfig;
}): string[] {
  const { backupDir, targetDir, newPackageFiles, prevManifest, preserveConfig } = opts;
  if (!fs.existsSync(backupDir) || !fs.existsSync(targetDir)) return [];

  const excludeTop = new Set(['.git', 'node_modules']);
  const oldFiles = listRegularFilesSafe(backupDir, { excludeTopDirs: excludeTop });
  const prevPkgSet = prevManifest ? new Set(prevManifest.packageFiles) : null;
  const preserved: string[] = [];

  for (const rel of oldFiles) {
    const isOverride = isUserOverridePreserved(rel, preserveConfig);
    const inNewBundle = newPackageFiles.has(rel);

    const shouldRestore =
      isOverride ||
      (!inNewBundle &&
        (isProtectedUserFile(rel, preserveConfig) || (prevPkgSet !== null && !prevPkgSet.has(rel))));

    if (!shouldRestore) continue;

    const srcFile = path.join(backupDir, ...rel.split('/'));
    const destFile = assertSafeDestPathNoSymlinks(targetDir, rel);
    fs.mkdirSync(path.dirname(destFile), { recursive: true });
    fs.copyFileSync(srcFile, destFile);
    preserved.push(rel);
  }

  return preserved;
}

async function writeFileInPlaceVerified(
  srcFile: string,
  destFile: string,
  expectedSha256: string,
  fsOps?: SwapFsOps,
): Promise<void> {
  const doRename = fsOps?.renameSync ?? fs.renameSync;
  const doCopy = fsOps?.copyFileSync ?? fs.copyFileSync;
  const doWrite = fsOps?.writeFileSync ?? fs.writeFileSync;
  const delays = fsOps?.retryDelaysMs ?? DEFAULT_RENAME_RETRY_DELAYS_MS;

  // Strategy 1: atomic same-directory temp file + rename (with retry)
  const tmpFile = path.join(
    path.dirname(destFile),
    `.agy-tmp-${process.pid}-${randomBytes(4).toString('hex')}`,
  );
  let renamedOk = false;
  try {
    doCopy(srcFile, tmpFile);
    await renameWithRetryAsync(tmpFile, destFile, { renameSync: doRename, retryDelaysMs: delays.slice(0, 2) });
    renamedOk = true;
  } catch (err) {
    try {
      if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
    } catch {
      // ignore temp cleanup failure
    }
    if (!isLockError(err)) {
      throw err;
    }
  }

  // Strategy 2: direct in-place overwrite with retry (works on Windows when directory handle prevents rename)
  if (!renamedOk) {
    let lastErr: unknown;
    let wrote = false;
    for (let attempt = 0; attempt <= delays.length; attempt += 1) {
      try {
        try {
          doCopy(srcFile, destFile);
        } catch (copyErr) {
          if (!isLockError(copyErr)) throw copyErr;
          // Clear Windows read-only attribute if present before direct overwrite fallback
          try {
            fs.chmodSync(destFile, 0o666);
          } catch {
            // ignore chmod errors
          }
          const bytes = fs.readFileSync(srcFile);
          doWrite(destFile, bytes);
        }
        wrote = true;
        break;
      } catch (err) {
        lastErr = err;
        if (!isLockError(err) || attempt >= delays.length) {
          throw err;
        }
        await sleep(delays[attempt]!);
      }
    }
    if (!wrote) throw lastErr;
  }

  const actualSha = sha256File(destFile);
  if (actualSha !== expectedSha256) {
    throw new Error(`SHA-256 verification mismatch after writing "${destFile}"`);
  }
}

function pruneEmptyParentDirs(startDir: string, stopAtDir: string): void {
  const realStop = fs.realpathSync(stopAtDir);
  let cur = path.resolve(startDir);
  while (cur !== realStop && cur.startsWith(`${realStop}${path.sep}`)) {
    try {
      const entries = fs.readdirSync(cur);
      if (entries.length > 0) break;
      fs.rmdirSync(cur);
      cur = path.dirname(cur);
    } catch {
      break;
    }
  }
}

/**
 * Fallback in-place per-file sync used when whole-directory `renameSync` fails on Windows with `EBUSY`/`EPERM`/`EACCES`.
 * - Skips rewriting identical files (same SHA-256) to avoid touching unchanged locked files.
 * - Backs up every overwritten file externally before modifying it.
 * - Verifies SHA-256 of every written file.
 * - Automatically rolls back all overwritten & newly created files if any file fails mid-sync.
 * - Preserves local/user files and only prunes obsolete files tracked in `prevManifest`.
 */
export async function syncDirectoryInPlace(opts: {
  srcDir: string;
  destDir: string;
  backupDir: string;
  prevManifest: InstalledFileManifest | null;
  preserveConfig: PreserveConfig;
  fsOps?: SwapFsOps;
}): Promise<InPlaceSyncResult> {
  const { srcDir, destDir, backupDir, prevManifest, preserveConfig, fsOps } = opts;
  const srcRelFiles = listRegularFilesSafe(srcDir);
  const srcHashes = new Map<string, string>();
  for (const rel of srcRelFiles) {
    srcHashes.set(rel, sha256File(path.join(srcDir, ...rel.split('/'))));
  }

  fs.mkdirSync(backupDir, { recursive: true });

  const overwrittenFiles: string[] = [];
  const createdFiles: string[] = [];
  const createdDirs: string[] = [];
  const preservedFiles: string[] = [];
  const warnings: string[] = [];
  let filesCopied = 0;
  let filesSkippedUnchanged = 0;

  const ensureParentDirTracked = (destFile: string) => {
    const missing: string[] = [];
    let cur = path.dirname(destFile);
    const realDest = fs.realpathSync(destDir);
    while (cur !== realDest && cur.startsWith(`${realDest}${path.sep}`) && !fs.existsSync(cur)) {
      missing.push(cur);
      cur = path.dirname(cur);
    }
    missing.reverse();
    for (const d of missing) {
      fs.mkdirSync(d, { recursive: true });
      createdDirs.push(d);
    }
  };

  try {
    for (const rel of srcRelFiles) {
      const srcFile = path.join(srcDir, ...rel.split('/'));
      const expectedHash = srcHashes.get(rel)!;
      const destFile = assertSafeDestPathNoSymlinks(destDir, rel);

      let destStat: fs.Stats | null = null;
      try {
        destStat = fs.lstatSync(destFile);
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') throw err;
      }

      if (destStat) {
        if (isUserOverridePreserved(rel, preserveConfig)) {
          preservedFiles.push(rel);
          continue;
        }
        if (!destStat.isFile()) {
          throw new Error(`Cannot overwrite non-regular entry "${rel}" during in-place update`);
        }
        const existingHash = sha256File(destFile);
        if (existingHash === expectedHash) {
          filesSkippedUnchanged += 1;
          continue;
        }
        // Back up existing file externally before modifying
        const backupFile = path.join(backupDir, ...rel.split('/'));
        fs.mkdirSync(path.dirname(backupFile), { recursive: true });
        fs.copyFileSync(destFile, backupFile);
        overwrittenFiles.push(rel);

        await writeFileInPlaceVerified(srcFile, destFile, expectedHash, fsOps);
        filesCopied += 1;
      } else {
        ensureParentDirTracked(destFile);
        createdFiles.push(rel);
        await writeFileInPlaceVerified(srcFile, destFile, expectedHash, fsOps);
        filesCopied += 1;
      }
    }
  } catch (err) {
    // Full rollback of overwritten & created files
    for (let i = overwrittenFiles.length - 1; i >= 0; i -= 1) {
      const rel = overwrittenFiles[i]!;
      try {
        const backupFile = path.join(backupDir, ...rel.split('/'));
        const destFile = path.join(destDir, ...rel.split('/'));
        if (fs.existsSync(backupFile)) {
          fs.copyFileSync(backupFile, destFile);
        }
      } catch {
        // best-effort rollback
      }
    }
    for (let i = createdFiles.length - 1; i >= 0; i -= 1) {
      const rel = createdFiles[i]!;
      try {
        const destFile = path.join(destDir, ...rel.split('/'));
        if (fs.existsSync(destFile)) fs.unlinkSync(destFile);
      } catch {
        // best-effort rollback
      }
    }
    for (let i = createdDirs.length - 1; i >= 0; i -= 1) {
      try {
        fs.rmdirSync(createdDirs[i]!);
      } catch {
        // best-effort rollback
      }
    }
    await removePathBestEffort(backupDir, { retryDelaysMs: fsOps?.retryDelaysMs });
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(
      `In-place plugin update failed and rolled back (${msg}). If this plugin has an active MCP server or locked native addon, disable it first and retry.`,
    );
  }

  // Prune obsolete package files tracked in prevManifest (never deleting user/preserved files)
  let filesPruned = 0;
  const srcSet = new Set(srcRelFiles);
  const doUnlink = fsOps?.unlinkSync ?? fs.unlinkSync;
  if (prevManifest) {
    for (const oldRel of prevManifest.allFiles) {
      if (srcSet.has(oldRel)) continue;
      if (!oldRel.startsWith('node_modules/') && isProtectedUserFile(oldRel, preserveConfig)) {
        if (!preservedFiles.includes(oldRel)) preservedFiles.push(oldRel);
        continue;
      }
      try {
        const oldAbs = assertSafeDestPathNoSymlinks(destDir, oldRel);
        if (fs.existsSync(oldAbs)) {
          doUnlink(oldAbs);
          filesPruned += 1;
          pruneEmptyParentDirs(path.dirname(oldAbs), destDir);
        }
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') {
          warnings.push(`Could not remove obsolete file "${oldRel}": ${err instanceof Error ? err.message : String(err)}`);
        }
      }
    }
  }

  // Record any existing non-package user files retained in-place (excluding node_modules/.git)
  const remainingPkgFiles = listRegularFilesSafe(destDir, { excludeTopDirs: new Set(['.git', 'node_modules']) });
  for (const rel of remainingPkgFiles) {
    if (!srcSet.has(rel) && !preservedFiles.includes(rel)) {
      preservedFiles.push(rel);
    }
  }
  preservedFiles.sort();

  const cleaned = await removePathBestEffort(backupDir, { retryDelaysMs: fsOps?.retryDelaysMs });
  if (!cleaned) {
    warnings.push(`Left temporary backup directory "${path.basename(backupDir)}" for later cleanup.`);
  }

  return {
    filesCopied,
    filesSkippedUnchanged,
    filesPruned,
    preservedFiles,
    warnings,
  };
}

/**
 * Resolve the safest npm CLI invocation:
 * Prefers Node's own bundled `npm-cli.js` executed directly via `process.execPath` (`shell: false`),
 * avoiding older/mismatched global `npm.cmd` wrappers and Windows `cmd.exe` quoting pitfalls.
 */
export function resolveNpmInvocation(opts?: {
  execPath?: string;
  platform?: NodeJS.Platform;
  existsSync?: (p: string) => boolean;
}): { cmd: string; prefixArgs: string[]; shell: boolean; bundled: boolean } {
  const execPath = opts?.execPath ?? process.execPath;
  const platform = opts?.platform ?? process.platform;
  const checkExists = opts?.existsSync ?? fs.existsSync;
  const execDir = path.dirname(execPath);

  const candidates =
    platform === 'win32'
      ? [
          path.join(execDir, 'node_modules', 'npm', 'bin', 'npm-cli.js'),
          path.join(execDir, '..', 'node_modules', 'npm', 'bin', 'npm-cli.js'),
        ]
      : [
          path.join(execDir, '..', 'lib', 'node_modules', 'npm', 'bin', 'npm-cli.js'),
          path.join(execDir, 'node_modules', 'npm', 'bin', 'npm-cli.js'),
        ];

  for (const candidate of candidates) {
    try {
      if (checkExists(candidate)) {
        return {
          cmd: execPath,
          prefixArgs: [candidate],
          shell: false,
          bundled: true,
        };
      }
    } catch {
      // ignore probe errors
    }
  }

  const isWin = platform === 'win32';
  return {
    cmd: isWin ? 'npm.cmd' : 'npm',
    prefixArgs: [],
    shell: isWin,
    bundled: false,
  };
}

/**
 * Produce a clean minimal production `package.json` stripping `devDependencies` (and lifecycle scripts
 * unless `allowScripts` is true) to prevent `@npmcli/arborist` `#loadPeerSet` `edgesOut` crashes
 * when installing production dependencies in extracted plugin tarballs.
 */
export function buildCleanProdPackageJson(
  rawPkg: Record<string, unknown>,
  allowScripts: boolean,
): Record<string, unknown> {
  const allowedKeys = [
    'name',
    'version',
    'type',
    'dependencies',
    'optionalDependencies',
    'peerDependencies',
    'peerDependenciesMeta',
    'bundledDependencies',
    'bundleDependencies',
    'overrides',
    'engines',
    'os',
    'cpu',
  ] as const;
  const clean: Record<string, unknown> = {};
  for (const key of allowedKeys) {
    if (rawPkg[key] !== undefined) {
      clean[key] = rawPkg[key];
    }
  }
  if (allowScripts && rawPkg['scripts'] !== undefined) {
    clean['scripts'] = rawPkg['scripts'];
  }
  return clean;
}

/**
 * Detect mirror sync lag or mirror availability errors (e.g. `ETARGET` / HTTP 404 from npmmirror)
 * that warrant an automatic one-time retry against `https://registry.npmjs.org`.
 */
export function isMirrorSyncFallbackError(output: string): boolean {
  return /\b(?:ETARGET|notarget|E404|ECONNRESET|ETIMEDOUT|ENOTFOUND|EAI_AGAIN|ECONNREFUSED)\b|No matching version found|404\s+Not\s+Found|fetch failed/i.test(
    output,
  );
}
