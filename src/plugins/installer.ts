import { spawn } from 'node:child_process';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { withFileLock } from 'agy-plugin-kit/io';
import {
  assertSafeRemoteHttpsUrl,
  CN_NPM_REGISTRY,
  fetchGithubBuffer,
  fetchWithTimeout,
  isValidGithubSlug,
  OFFICIAL_NPM_REGISTRY,
  readResponseBufferWithLimit,
  resolveEffectiveNpmRegistry,
  validateSafeHttpsSettingUrl,
} from '../net/http.js';
import { scanPluginDirectory } from '../scanner/capabilities.js';
import { MarketStore, redactText } from '../store/index.js';
import type {
  CapabilityScanResult,
  CatalogPlugin,
  InstallSourceKind,
  InstalledPlugin,
  MarketSettings,
  UpdateCheckItem,
} from '../types.js';
import { clearInstalledPluginCache, parseJsonc } from './inventory.js';
import {
  buildCleanProdPackageJson,
  collectPreserveConfig,
  isLockError,
  isMirrorSyncFallbackError,
  listRegularFilesSafe,
  loadInstalledManifest,
  removeInstalledManifest,
  removePathBestEffort,
  renameWithRetryAsync,
  resolveNpmInvocation,
  restorePreservedFilesFromBackup,
  saveInstalledManifest,
  syncDirectoryInPlace,
  type SwapFsOps,
} from './swap.js';

const DIR_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;
const NPM_SPEC_RE = /^(?:@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*(?:@[a-zA-Z0-9._-]+)?$/;
const GITHUB_SLUG_RE = /^(?:github:)?([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)(?:#([A-Za-z0-9._/-]+))?$/;
const SAFE_CLI_REGISTRY_RE = /^https:\/\/[A-Za-z0-9._:/~-]+$/;

const MAX_TARBALL_DOWNLOAD_BYTES = 50 * 1024 * 1024; // 50 MiB compressed
const MAX_EXTRACT_FILES = 4000;
const MAX_EXTRACT_TOTAL_BYTES = 100 * 1024 * 1024; // 100 MiB uncompressed
const MAX_CMD_OUTPUT_BYTES = 10 * 1024 * 1024;
const UPDATE_CHECK_CONCURRENCY = 6;

const NUMERIC_ID_RE = /^\d+$/;

function parseSemver(v: string): { core: [number, number, number]; pre: string[] } {
  const withoutBuild = v.trim().replace(/^v/i, '').split('+', 1)[0] ?? '';
  const dashIdx = withoutBuild.indexOf('-');
  const coreStr = dashIdx === -1 ? withoutBuild : withoutBuild.slice(0, dashIdx);
  const preStr = dashIdx === -1 ? '' : withoutBuild.slice(dashIdx + 1);
  const nums = coreStr.split('.').map((n) => Number.parseInt(n, 10) || 0);
  return {
    core: [nums[0] ?? 0, nums[1] ?? 0, nums[2] ?? 0],
    pre: preStr ? preStr.split('.').filter((s) => s.length > 0) : [],
  };
}

/**
 * SemVer 2.0.0 comparator: returns `1` if `a > b`, `-1` if `a < b`, `0` if equal.
 * Properly compares numeric prerelease identifiers (e.g. `1.0.0-alpha.10 > 1.0.0-alpha.2`).
 */
export function compareSemver(a: string, b: string): number {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  for (let i = 0; i < 3; i += 1) {
    if (pa.core[i]! !== pb.core[i]!) return pa.core[i]! > pb.core[i]! ? 1 : -1;
  }
  if (pa.pre.length === 0 && pb.pre.length === 0) return 0;
  if (pa.pre.length === 0) return 1;
  if (pb.pre.length === 0) return -1;

  const len = Math.max(pa.pre.length, pb.pre.length);
  for (let i = 0; i < len; i += 1) {
    const ia = pa.pre[i];
    const ib = pb.pre[i];
    if (ia === undefined) return -1;
    if (ib === undefined) return 1;
    if (ia === ib) continue;
    const aNum = NUMERIC_ID_RE.test(ia);
    const bNum = NUMERIC_ID_RE.test(ib);
    if (aNum && bNum) {
      const na = Number(ia);
      const nb = Number(ib);
      if (na !== nb) return na > nb ? 1 : -1;
    } else if (aNum && !bNum) {
      return -1;
    } else if (!aNum && bNum) {
      return 1;
    } else {
      return ia > ib ? 1 : -1;
    }
  }
  return 0;
}

function sanitizeDirName(raw: string): string {
  const base = raw
    .trim()
    .replace(/^@[^/]+\//, '')
    .replace(/[^a-zA-Z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64);
  if (!base || !DIR_NAME_RE.test(base) || base === '.' || base === '..') {
    throw new Error(`Invalid target plugin directory name: "${raw}"`);
  }
  return base;
}

function pathExistsOrSymlink(target: string): boolean {
  try {
    fs.lstatSync(target);
    return true;
  } catch {
    return false;
  }
}

function removeExistingPath(target: string): void {
  let st: fs.Stats;
  try {
    st = fs.lstatSync(target);
  } catch {
    return;
  }
  if (st.isSymbolicLink() || st.isFile()) {
    fs.unlinkSync(target);
  } else {
    fs.rmSync(target, { recursive: true, force: true });
  }
}

async function runCmdAsync(
  cmd: string,
  args: string[],
  cwd: string,
  timeoutMs = 120_000,
  opts?: { shell?: boolean; env?: NodeJS.ProcessEnv },
): Promise<{
  ok: boolean;
  stdout: string;
  stderr: string;
  code: number;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
}> {
  return new Promise((resolve) => {
    let settled = false;
    let timedOut = false;
    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let stdoutBytes = 0;
    let stderrBytes = 0;
    let stdoutTruncated = false;
    let stderrTruncated = false;

    const child = spawn(cmd, args, {
      cwd,
      stdio: ['ignore', 'pipe', 'pipe'],
      shell: opts?.shell ?? false,
      ...(opts?.env ? { env: opts.env } : {}),
    });

    const finish = (code: number, extraErr?: string) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      const stdout = Buffer.concat(stdoutChunks).toString('utf8');
      const stderrBase = Buffer.concat(stderrChunks).toString('utf8');
      const stderr = extraErr ? (stderrBase ? `${stderrBase}\n${extraErr}` : extraErr) : stderrBase;
      resolve({
        ok: code === 0 && !extraErr && !timedOut,
        stdout,
        stderr,
        code,
        stdoutTruncated,
        stderrTruncated,
      });
    };

    const timer = setTimeout(() => {
      timedOut = true;
      try {
        child.kill('SIGTERM');
      } catch {
        // ignore
      }
      const killTimer = setTimeout(() => {
        try {
          child.kill('SIGKILL');
        } catch {
          // ignore
        }
      }, 2_000);
      killTimer.unref?.();
      finish(124, `Command timed out after ${timeoutMs}ms`);
    }, timeoutMs);
    timer.unref?.();

    child.stdout?.on('data', (chunk: Buffer) => {
      if (stdoutBytes + chunk.byteLength <= MAX_CMD_OUTPUT_BYTES) {
        stdoutChunks.push(chunk);
        stdoutBytes += chunk.byteLength;
      } else {
        stdoutTruncated = true;
      }
    });

    child.stderr?.on('data', (chunk: Buffer) => {
      if (stderrBytes + chunk.byteLength <= MAX_CMD_OUTPUT_BYTES) {
        stderrChunks.push(chunk);
        stderrBytes += chunk.byteLength;
      } else {
        stderrTruncated = true;
      }
    });

    child.on('error', (err) => {
      finish(1, err.message);
    });

    child.on('close', (code) => {
      finish(code ?? 1);
    });
  });
}

export function parseTarVerboseSize(line: string): number {
  // GNU tar: -rw-r--r--[+] user/group (even with spaces) 1234 2026-12-26 12:00[:00] path
  const gnu = /^\S+\s+.+?\s+(\d+)\s+\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}(?::\d{2})?\s+/.exec(line);
  if (gnu) return Number.parseInt(gnu[1]!, 10) || 0;
  // BSD/macOS/Windows tar: -rw-r--r--[@+]  0 owner group (spaces ok) 1234 Dec 26 12:00|2026 path
  const bsd =
    /^\S+\s+\d+\s+.+?\s+(\d+)\s+(?:[A-Za-z]{3}\s+\d{1,2}|\d{1,2}\s+[A-Za-z]{3})\s+(?:\d{2}:\d{2}|\d{4})\s+/.exec(line);
  if (bsd) return Number.parseInt(bsd[1]!, 10) || 0;
  return 0;
}

const SRI_STRENGTH: Record<'sha512' | 'sha384' | 'sha256', number> = {
  sha512: 3,
  sha384: 2,
  sha256: 1,
};

/**
 * Verify a downloaded buffer against a W3C Subresource Integrity string (e.g. `sha512-...`).
 * Enforces the strongest supported algorithm present using constant-time digest comparison.
 */
export function verifySriIntegrity(buffer: Buffer, integrity: string): void {
  const tokens = integrity.trim().split(/\s+/).filter(Boolean);
  const parsed: Array<{ alg: 'sha512' | 'sha384' | 'sha256'; digest: Buffer; strength: number }> = [];
  for (const tok of tokens) {
    const m = /^(sha512|sha384|sha256)-([A-Za-z0-9+/=]+)$/.exec(tok);
    if (!m) continue;
    const alg = m[1] as 'sha512' | 'sha384' | 'sha256';
    const digest = Buffer.from(m[2]!, 'base64');
    if (digest.length === 0) continue;
    parsed.push({ alg, digest, strength: SRI_STRENGTH[alg] });
  }
  if (parsed.length === 0) {
    throw new Error('Tarball integrity verification failed: unsupported or malformed SRI integrity string');
  }
  const maxStrength = Math.max(...parsed.map((p) => p.strength));
  const candidates = parsed.filter((p) => p.strength === maxStrength);
  const computedByAlg = new Map<string, Buffer>();
  for (const cand of candidates) {
    let actual = computedByAlg.get(cand.alg);
    if (!actual) {
      actual = createHash(cand.alg).update(buffer).digest();
      computedByAlg.set(cand.alg, actual);
    }
    if (actual.length === cand.digest.length && timingSafeEqual(actual, cand.digest)) {
      return;
    }
  }
  throw new Error('Tarball integrity verification failed (SRI digest mismatch) / 压缩包完整性校验失败');
}

export function resolveCatalogInstallCoords(
  plugin: CatalogPlugin,
): { sourceKind: Exclude<InstallSourceKind, 'catalog'>; spec: string } {
  if (plugin.npm?.trim()) return { sourceKind: 'npm', spec: plugin.npm.trim() };
  if (plugin.tarball?.trim()) return { sourceKind: 'tarball', spec: plugin.tarball.trim() };
  if (plugin.github?.trim()) return { sourceKind: 'github', spec: plugin.github.trim() };
  throw new Error(`Catalog entry "${plugin.name}" has no installable npm, tarball, or GitHub source`);
}

function isUnsafeArchiveEntryPath(entry: string): boolean {
  if (!entry || entry.includes('\0')) return true;
  if (entry.startsWith('/') || entry.startsWith('\\')) return true;
  if (/^[a-zA-Z]:/.test(entry)) return true;
  if (/(^|[\\/])\.\.([\\/]|$)/.test(entry)) return true;
  return false;
}

function verifyExtractedTree(destDir: string): void {
  const realDest = fs.realpathSync(destDir);
  let fileCount = 0;
  let totalBytes = 0;
  const stack: string[] = [destDir];

  while (stack.length > 0) {
    const dir = stack.pop()!;
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      const st = fs.lstatSync(full);
      if (st.isSymbolicLink()) {
        throw new Error(`Blocked symlink inside extracted archive: ${path.relative(destDir, full)}`);
      }
      if (!st.isFile() && !st.isDirectory()) {
        throw new Error(`Blocked special file inside extracted archive: ${path.relative(destDir, full)}`);
      }
      const real = fs.realpathSync(full);
      if (real !== realDest && !real.startsWith(`${realDest}${path.sep}`)) {
        throw new Error(`Extracted archive entry escaped staging root: ${path.relative(destDir, full)}`);
      }
      fileCount += 1;
      if (fileCount > MAX_EXTRACT_FILES) {
        throw new Error(`Archive exceeds maximum allowed file count (${MAX_EXTRACT_FILES})`);
      }
      if (st.isFile()) {
        totalBytes += st.size;
        if (totalBytes > MAX_EXTRACT_TOTAL_BYTES) {
          throw new Error(`Archive exceeds maximum extracted size (${MAX_EXTRACT_TOTAL_BYTES} bytes)`);
        }
      } else if (st.isDirectory()) {
        stack.push(full);
      }
    }
  }
}

/**
 * Safely extract a `.tgz` / `.tar.gz` archive using async system `tar` after:
 * 1. Verbose inspection (`tar -tvzf`) rejecting symlinks (`l`), hardlinks (`h`), device nodes (`c`/`b`),
 *    FIFOs (`p`), sockets (`s`), and enforcing file-count & uncompressed byte ceilings (anti-tar-bomb).
 * 2. Path inspection (`tar -tzf`) rejecting POSIX/Windows traversal (`../`, `..\`), absolute paths, and drive prefixes (`C:`).
 * 3. Post-extraction `lstatSync` + `realpathSync` boundary verification inside `destDir`.
 */
export async function extractTarballSafely(tarballPath: string, destDir: string): Promise<string> {
  const cwd = path.dirname(tarballPath);
  const tarEnv: NodeJS.ProcessEnv = { ...process.env, LC_ALL: 'C', LANG: 'C' };
  const verbose = await runCmdAsync('tar', ['-tvzf', tarballPath], cwd, 30_000, { env: tarEnv });
  if (!verbose.ok) {
    throw new Error(`Failed to inspect archive: ${verbose.stderr || 'invalid tar.gz'}`);
  }
  if (verbose.stdoutTruncated || verbose.stderrTruncated) {
    throw new Error('Archive verbose listing exceeded output safety limit (truncated)');
  }
  const verboseLines = verbose.stdout.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  if (verboseLines.length === 0) throw new Error('Archive is empty');
  if (verboseLines.length > MAX_EXTRACT_FILES) {
    throw new Error(`Archive exceeds maximum allowed file count (${MAX_EXTRACT_FILES})`);
  }

  let declaredTotalBytes = 0;
  for (const line of verboseLines) {
    const typeChar = line[0] ?? '';
    if (typeChar === 'l' || typeChar === 'h') {
      throw new Error(`Blocked symlink/hardlink entry in archive: ${line.slice(0, 120)}`);
    }
    if (typeChar === 'c' || typeChar === 'b' || typeChar === 'p' || typeChar === 's') {
      throw new Error(`Blocked special device/FIFO entry in archive: ${line.slice(0, 120)}`);
    }
    if (typeChar !== '-' && typeChar !== 'd') {
      throw new Error(`Blocked unsupported tar entry type "${typeChar}": ${line.slice(0, 120)}`);
    }
    if (typeChar === '-') {
      declaredTotalBytes += parseTarVerboseSize(line);
      if (declaredTotalBytes > MAX_EXTRACT_TOTAL_BYTES) {
        throw new Error(`Archive exceeds maximum extracted size (${MAX_EXTRACT_TOTAL_BYTES} bytes)`);
      }
    }
  }

  const list = await runCmdAsync('tar', ['-tzf', tarballPath], cwd, 30_000, { env: tarEnv });
  if (!list.ok) {
    throw new Error(`Failed to list archive paths: ${list.stderr || 'invalid tar.gz'}`);
  }
  if (list.stdoutTruncated || list.stderrTruncated) {
    throw new Error('Archive path listing exceeded output safety limit (truncated)');
  }
  const entries = list.stdout.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  if (entries.length === 0) throw new Error('Archive is empty');
  if (entries.length > MAX_EXTRACT_FILES) {
    throw new Error(`Archive exceeds maximum allowed file count (${MAX_EXTRACT_FILES})`);
  }
  for (const entry of entries) {
    if (isUnsafeArchiveEntryPath(entry)) {
      throw new Error(`Blocked unsafe archive entry (path traversal): ${entry}`);
    }
  }

  fs.mkdirSync(destDir, { recursive: true });
  let ext = await runCmdAsync(
    'tar',
    ['-xzf', tarballPath, '--no-same-owner', '--no-same-permissions', '-C', destDir],
    destDir,
    60_000,
    { env: tarEnv },
  );
  if (!ext.ok && /(?:unrecognized|unknown|illegal)\s+option/i.test(ext.stderr)) {
    fs.rmSync(destDir, { recursive: true, force: true });
    fs.mkdirSync(destDir, { recursive: true });
    ext = await runCmdAsync('tar', ['-xzf', tarballPath, '-C', destDir], destDir, 60_000, { env: tarEnv });
  }
  if (!ext.ok) {
    throw new Error(`Failed to extract archive: ${ext.stderr}`);
  }

  // Defense-in-depth post-extraction boundary check
  verifyExtractedTree(destDir);

  // Locate the directory containing plugin.json (either destDir itself or a single top-level folder like package/ or repo-main/)
  if (fs.existsSync(path.join(destDir, 'plugin.json'))) {
    return destDir;
  }
  const top = fs.readdirSync(destDir, { withFileTypes: true }).filter((d) => d.isDirectory() && !d.name.startsWith('.'));
  if (top.length === 1) {
    const candidate = path.join(destDir, top[0]!.name);
    if (fs.existsSync(path.join(candidate, 'plugin.json'))) {
      return candidate;
    }
  }
  throw new Error('Archive does not contain a valid Antigravity plugin.json at its root');
}

function validateExtractedPlugin(dir: string): { name: string; version?: string; hasDependencies: boolean } {
  const manifestFile = path.join(dir, 'plugin.json');
  if (!fs.existsSync(manifestFile)) {
    throw new Error('Missing plugin.json in plugin bundle');
  }
  const manifest = parseJsonc(fs.readFileSync(manifestFile, 'utf8'));
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
    throw new Error('plugin.json must be a JSON object');
  }
  const m = manifest as Record<string, unknown>;
  const name = typeof m.name === 'string' && m.name.trim() ? m.name.trim() : path.basename(dir);
  let version = typeof m.version === 'string' ? m.version.trim() : undefined;
  let hasDependencies = false;

  const pkgFile = path.join(dir, 'package.json');
  if (fs.existsSync(pkgFile)) {
    try {
      const parsed = parseJsonc(fs.readFileSync(pkgFile, 'utf8'));
      const pkg =
        parsed && typeof parsed === 'object' && !Array.isArray(parsed)
          ? (parsed as {
              version?: string;
              dependencies?: Record<string, string>;
              optionalDependencies?: Record<string, string>;
            })
          : {};
      if (!version && typeof pkg.version === 'string') version = pkg.version;
      const hasDeps = Boolean(
        pkg.dependencies &&
          typeof pkg.dependencies === 'object' &&
          !Array.isArray(pkg.dependencies) &&
          Object.keys(pkg.dependencies).length > 0,
      );
      const hasOptDeps = Boolean(
        pkg.optionalDependencies &&
          typeof pkg.optionalDependencies === 'object' &&
          !Array.isArray(pkg.optionalDependencies) &&
          Object.keys(pkg.optionalDependencies).length > 0,
      );
      hasDependencies = hasDeps || hasOptDeps;
    } catch {
      // non-fatal
    }
  }
  return { name, version, hasDependencies };
}

function computeDirectoryContentDigest(
  rootDir: string,
  opts?: { excludeTopDirs?: ReadonlySet<string> },
): string {
  const files = listRegularFilesSafe(rootDir, opts);
  const hash = createHash('sha256');
  for (const rel of files) {
    const buf = fs.readFileSync(path.join(rootDir, ...rel.split('/')));
    hash.update(`${Buffer.byteLength(rel, 'utf8')}:${rel}\0${buf.byteLength}\0`);
    hash.update(buf);
    hash.update('\0');
  }
  return hash.digest('hex');
}

function removeBundledNpmrcFiles(rootDir: string): number {
  let removed = 0;
  const stack: string[] = [rootDir];
  while (stack.length > 0) {
    const dir = stack.pop()!;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (entry.name === 'node_modules' || entry.name === '.git') continue;
        stack.push(full);
      } else if (entry.isFile() && entry.name.toLowerCase() === '.npmrc') {
        try {
          fs.unlinkSync(full);
          removed += 1;
        } catch {
          // ignore
        }
      }
    }
  }
  return removed;
}

function buildIsolatedNpmEnv(emptyUserNpmrcPath: string, emptyGlobalNpmrcPath: string): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  const blockedLower = new Set([
    'npm_config_userconfig',
    'npm_config_globalconfig',
    'npm_config_ignore_scripts',
    'npm_config_script_shell',
    'npm_config_onload_script',
  ]);
  for (const [k, v] of Object.entries(process.env)) {
    if (blockedLower.has(k.toLowerCase())) continue;
    env[k] = v;
  }
  // Use two distinct empty files: @npmcli/config throws "double-loading config ... as 'global',
  // previously loaded as 'user'" if userconfig and globalconfig resolve to the same path.
  env['NPM_CONFIG_USERCONFIG'] = emptyUserNpmrcPath;
  env['NPM_CONFIG_GLOBALCONFIG'] = emptyGlobalNpmrcPath;
  return env;
}

export interface InstallRequest {
  sourceKind: InstallSourceKind;
  spec: string;
  targetDir?: string;
  linkLocal?: boolean;
  allowLifecycleScripts?: boolean;
  catalogPlugin?: CatalogPlugin;
  /** Optional custom fetch implementation (primarily for tests). */
  fetchImpl?: typeof fetch;
  /** Optional URL validator override (primarily for offline tests). */
  urlValidator?: (url: string) => Promise<URL>;
  /** Optional filesystem retry/override hooks (primarily for tests). */
  fsOps?: SwapFsOps;
  /** Optional npm command runner override (primarily for tests). */
  runNpmCmd?: (
    cmd: string,
    args: string[],
    cwd: string,
    timeoutMs: number,
    opts?: { shell?: boolean; env?: NodeJS.ProcessEnv },
  ) => Promise<{ ok: boolean; stdout: string; stderr: string; code: number }>;
  /** Optional hook invoked after staging scan and strictly before modifying the target plugin directory. */
  onBeforeSwap?: (info: {
    dir: string;
    name: string;
    version?: string;
    scan: CapabilityScanResult;
    archiveSha256?: string;
  }) => void;
}

export interface InstallOutcome {
  dir: string;
  name: string;
  version?: string;
  targetPath: string;
  sourceKind: InstallSourceKind;
  spec: string;
  scan: CapabilityScanResult;
  replacedExisting: boolean;
  replaceMode?: 'fresh' | 'rename' | 'in-place' | 'symlink';
  preservedFiles?: string[];
  customizationLink: string;
}

async function resolveNpmTarballFromRegistry(
  registry: string,
  isCustom: boolean,
  pkgName: string,
  tagOrVersion: string,
  opts?: { fetchImpl?: typeof fetch; urlValidator?: (url: string) => Promise<URL> },
): Promise<{
  tarballUrl: string;
  version: string;
  pkgName: string;
  registryUsed: string;
  integrity?: string;
  shasum?: string;
}> {
  const validateUrl = opts?.urlValidator ?? assertSafeRemoteHttpsUrl;
  // Fetch abbreviated packument so both unscoped (`pkg`) and scoped (`@scope/pkg`) packages work cleanly
  const packumentUrl = `${registry}/${encodeURIComponent(pkgName)}`;
  if (isCustom) {
    await validateUrl(packumentUrl);
  }
  const res = await fetchWithTimeout(packumentUrl, {
    timeoutMs: 12_000,
    ssrfSafe: isCustom ? true : 'redirects',
    headers: { Accept: 'application/vnd.npm.install-v1+json' },
    fetchImpl: opts?.fetchImpl,
    urlValidator: opts?.urlValidator,
  });
  if (!res.ok) {
    throw new Error(`npm registry (${registry}) returned HTTP ${res.status} for ${pkgName}@${tagOrVersion}`);
  }
  const doc = (await res.json()) as {
    'dist-tags'?: Record<string, string>;
    versions?: Record<string, { version?: string; dist?: { tarball?: string; integrity?: string; shasum?: string } }>;
  };
  const distTags = doc['dist-tags'] && typeof doc['dist-tags'] === 'object' ? doc['dist-tags'] : {};
  const resolvedVer = Object.hasOwn(distTags, tagOrVersion) ? distTags[tagOrVersion]! : tagOrVersion;
  const versions = doc.versions && typeof doc.versions === 'object' ? doc.versions : {};
  const verMeta = Object.hasOwn(versions, resolvedVer) ? versions[resolvedVer] : undefined;
  const tarballUrl = verMeta?.dist?.tarball;
  if (!tarballUrl) {
    throw new Error(`npm metadata (${registry}) for ${pkgName}@${tagOrVersion} does not contain dist.tarball`);
  }
  // Validate dist.tarball against SSRF before downloading
  await validateUrl(tarballUrl);
  return {
    tarballUrl,
    version: verMeta.version ?? resolvedVer,
    pkgName,
    registryUsed: registry,
    ...(typeof verMeta.dist?.integrity === 'string' && verMeta.dist.integrity.trim()
      ? { integrity: verMeta.dist.integrity.trim() }
      : {}),
    ...(typeof verMeta.dist?.shasum === 'string' && verMeta.dist.shasum.trim()
      ? { shasum: verMeta.dist.shasum.trim() }
      : {}),
  };
}

export async function resolveNpmTarballUrl(
  npmSpec: string,
  settings: MarketSettings,
  opts?: { fetchImpl?: typeof fetch; urlValidator?: (url: string) => Promise<URL>; forceOfficialRegistry?: boolean },
): Promise<{
  tarballUrl: string;
  version: string;
  pkgName: string;
  registryUsed: string;
  usedOfficialFallback?: boolean;
  integrity?: string;
  shasum?: string;
}> {
  const clean = npmSpec.trim();
  if (!NPM_SPEC_RE.test(clean)) {
    throw new Error(`Invalid npm package specifier: "${npmSpec}"`);
  }
  // Split optional @version (skipping leading @scope/)
  const atIdx = clean.startsWith('@') ? clean.indexOf('@', 1) : clean.indexOf('@');
  const pkgName = atIdx === -1 ? clean : clean.slice(0, atIdx);
  const tagOrVersion = atIdx === -1 ? 'latest' : clean.slice(atIdx + 1) || 'latest';

  if (opts?.forceOfficialRegistry) {
    const res = await resolveNpmTarballFromRegistry(OFFICIAL_NPM_REGISTRY, false, pkgName, tagOrVersion, opts);
    return { ...res, usedOfficialFallback: true };
  }

  const { registry, isCustom } = resolveEffectiveNpmRegistry(settings);
  try {
    return await resolveNpmTarballFromRegistry(registry, isCustom, pkgName, tagOrVersion, opts);
  } catch (mirrorErr) {
    // When using a non-custom regional mirror (e.g. CN npmmirror) that lags behind or returns 404/ETARGET,
    // automatically retry once against the official npm registry.
    if (!isCustom && registry !== OFFICIAL_NPM_REGISTRY) {
      try {
        const officialRes = await resolveNpmTarballFromRegistry(OFFICIAL_NPM_REGISTRY, false, pkgName, tagOrVersion, opts);
        return { ...officialRes, usedOfficialFallback: true };
      } catch {
        throw mirrorErr;
      }
    }
    throw mirrorErr;
  }
}

function githubApiHeaders(): Record<string, string> {
  const headers: Record<string, string> = {
    Accept: 'application/vnd.github+json',
  };
  const token = (process.env['GITHUB_TOKEN'] || process.env['GH_TOKEN'] || '').trim();
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }
  return headers;
}

function assertSafeGithubRef(ref: string): void {
  if (!ref || ref.startsWith('/') || ref.endsWith('/') || ref.includes('//')) {
    throw new Error(`Invalid GitHub ref "${ref}": leading/trailing or empty path segments are not allowed`);
  }
  const segs = ref.split('/');
  if (segs.some((s) => s === '' || s === '.' || s === '..')) {
    throw new Error(`Invalid GitHub ref "${ref}": path traversal segments are not allowed`);
  }
}

export async function resolveGithubArchiveUrl(
  spec: string,
  settings: MarketSettings,
  opts?: { fetchImpl?: typeof fetch },
): Promise<{ archiveUrl: string; slug: string; ref: string }> {
  let clean = spec.trim();
  const urlMatch =
    /^https?:\/\/github\.com\/([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+?)(?:\.git)?(?:\/tree\/([A-Za-z0-9._/-]+))?\/?$/i.exec(
      clean,
    );
  if (urlMatch) {
    clean = urlMatch[2] ? `${urlMatch[1]}#${urlMatch[2]}` : urlMatch[1]!;
  }
  const m = GITHUB_SLUG_RE.exec(clean);
  if (!m || !isValidGithubSlug(m[1])) {
    throw new Error(`Invalid GitHub specifier: "${spec}". Expected owner/repo or owner/repo#ref`);
  }
  const slug = m[1]!;
  let ref = m[2];
  if (ref !== undefined) {
    assertSafeGithubRef(ref);
  } else {
    try {
      const res = await fetchWithTimeout(`https://api.github.com/repos/${slug}`, {
        timeoutMs: 8_000,
        headers: githubApiHeaders(),
        ssrfSafe: 'redirects',
        fetchImpl: opts?.fetchImpl,
      });
      if (res.ok) {
        const repo = (await res.json()) as { default_branch?: string };
        const candidate = typeof repo.default_branch === 'string' ? repo.default_branch.trim() : '';
        if (candidate) {
          try {
            assertSafeGithubRef(candidate);
            ref = candidate;
          } catch {
            ref = 'HEAD';
          }
        } else {
          ref = 'HEAD';
        }
      } else {
        ref = 'HEAD';
      }
    } catch {
      ref = 'HEAD';
    }
  }
  void settings;
  // Encode each path segment separately so branch names containing `/` (e.g. `release/v2`) remain valid
  const encodedRef = ref
    .split('/')
    .map((seg) => encodeURIComponent(seg))
    .join('/');
  const archiveUrl = `https://codeload.github.com/${slug}/tar.gz/${encodedRef}`;
  return { archiveUrl, slug, ref };
}

/**
 * Case-insensitive self-protection detector covering bare names, `./agy-market`,
 * `@scope/agy-market`, `npm:agy-market`, version suffixes, and GitHub slugs.
 */
export function isSelfPluginName(raw?: string): boolean {
  if (!raw) return false;
  const cleaned = raw.trim().replace(/[\\/]+$/, '');
  if (!cleaned) return false;
  const lower = cleaned.toLowerCase();
  if (lower === 'agy-market') return true;
  const noProto = lower.replace(/^npm:/, '').replace(/^(?:\.[\\/])+/, '');
  const noHash = noProto.replace(/#.*$/, '');
  const noScope = noHash.replace(/^@[^/]+\//, '');
  const noVer = noScope.replace(/@[^@/]+$/, '');
  if (noVer === 'agy-market') return true;
  const base = path.basename(cleaned.replace(/#.*$/, '')).toLowerCase();
  if (base === 'agy-market') return true;
  return false;
}

function assertNotSelfPlugin(dirName: string, pluginName?: string): void {
  if (isSelfPluginName(dirName) || isSelfPluginName(pluginName)) {
    throw new Error(
      'Refusing to install or overwrite agy-market from inside itself; use CLI `npx -y agy-market install` or Antigravity Customizations.',
    );
  }
}

export async function installPlugin(
  store: MarketStore,
  req: InstallRequest,
): Promise<InstallOutcome> {
  const settings = store.getStateReadonly().settings;
  const pluginsDir = store.pluginsDir;
  fs.mkdirSync(pluginsDir, { recursive: true });

  if (req.targetDir) {
    assertNotSelfPlugin(req.targetDir.trim());
  }
  if (req.catalogPlugin) {
    assertNotSelfPlugin(req.catalogPlugin.id, req.catalogPlugin.name);
  }

  const allowScripts = req.allowLifecycleScripts ?? settings.allowLifecycleScripts;
  const nonce = randomBytes(6).toString('hex');
  const stagingRoot = path.join(pluginsDir, `.agy-market-tmp-${process.pid}-${Date.now().toString(36)}-${nonce}`);
  let backupPath: string | null = null;
  let finalTargetPath = '';
  let commitDone = false;

  try {
    let sourceKind = req.sourceKind;
    let spec = req.spec.trim();
    let npmName = req.catalogPlugin?.npm ?? undefined;
    let githubSlug = req.catalogPlugin?.github ?? undefined;
    let tarballUrl = req.catalogPlugin?.tarball ?? undefined;

    if (sourceKind === 'catalog') {
      if (!req.catalogPlugin) throw new Error('Catalog plugin metadata missing');
      const coords = resolveCatalogInstallCoords(req.catalogPlugin);
      sourceKind = coords.sourceKind;
      spec = coords.spec;
    }

    let preparedDir = '';
    let resolvedVersion: string | undefined;
    let archiveSha256: string | undefined;

    if (sourceKind === 'local') {
      const localAbs = path.resolve(spec);
      if (!fs.existsSync(localAbs)) {
        throw new Error(`Local path does not exist: ${localAbs}`);
      }
      const stat = fs.statSync(localAbs);
      if (stat.isFile() && /\.(tgz|tar\.gz)$/i.test(localAbs)) {
        const localBuf = fs.readFileSync(localAbs);
        archiveSha256 = createHash('sha256').update(localBuf).digest('hex');
        preparedDir = await extractTarballSafely(localAbs, path.join(stagingRoot, 'extracted'));
      } else if (stat.isDirectory()) {
        const validated = validateExtractedPlugin(localAbs);
        const dirName = sanitizeDirName(req.targetDir || validated.name);
        assertNotSelfPlugin(dirName, validated.name);
        finalTargetPath = path.join(pluginsDir, dirName);
        if (path.resolve(finalTargetPath) === localAbs) {
          throw new Error('Target directory is identical to source directory');
        }
        const scan = scanPluginDirectory(localAbs);

        if (req.linkLocal) {
          const linkDigest = computeDirectoryContentDigest(localAbs, {
            excludeTopDirs: new Set(['.git', '.idea']),
          });
          req.onBeforeSwap?.({
            dir: dirName,
            name: validated.name,
            version: validated.version,
            scan,
            archiveSha256: linkDigest,
          });
          const lockPath = path.join(store.dataDir, '.locks', `${dirName}.lock`);
          return await withFileLock(lockPath, async () => {
            const replacedExisting = pathExistsOrSymlink(finalTargetPath);
            if (replacedExisting) {
              backupPath = path.join(
                pluginsDir,
                `.agy-market-bak-${dirName}-${Date.now().toString(36)}-${randomBytes(6).toString('hex')}`,
              );
              await renameWithRetryAsync(finalTargetPath, backupPath, req.fsOps);
            }
            try {
              fs.symlinkSync(localAbs, finalTargetPath, process.platform === 'win32' ? 'junction' : 'dir');
              const now = new Date().toISOString();
              const prev = store.getManagedMeta(dirName);
              store.setManagedMeta({
                dir: dirName,
                pluginName: validated.name,
                installSource: 'local',
                installSpec: localAbs,
                installedAt: prev?.installedAt ?? now,
                updatedAt: now,
                version: validated.version,
                catalogId: req.catalogPlugin?.id ?? prev?.catalogId,
              });
              clearInstalledPluginCache();
              commitDone = true;
            } catch (symErr) {
              if (backupPath && pathExistsOrSymlink(backupPath)) {
                try {
                  if (pathExistsOrSymlink(finalTargetPath)) {
                    removeExistingPath(finalTargetPath);
                  }
                  await renameWithRetryAsync(backupPath, finalTargetPath, req.fsOps);
                  backupPath = null;
                } catch {
                  // preserve backupPath for manual recovery
                }
              }
              throw symErr;
            }
            if (backupPath && pathExistsOrSymlink(backupPath)) {
              await removePathBestEffort(backupPath, req.fsOps);
              backupPath = null;
            }
            store.log('install', true, dirName, `linked local ${localAbs}`);
            return {
              dir: dirName,
              name: validated.name,
              version: validated.version,
              targetPath: finalTargetPath,
              sourceKind: 'local',
              spec: localAbs,
              scan,
              replacedExisting,
              replaceMode: 'symlink',
              preservedFiles: [],
              customizationLink: `[${validated.name}](customization://${dirName})`,
            };
          });
        }

        // Copy local directory to staging while rejecting any embedded symlinks
        const localReal = fs.realpathSync(localAbs);
        fs.mkdirSync(stagingRoot, { recursive: true });
        preparedDir = path.join(stagingRoot, 'copy');
        fs.cpSync(localReal, preparedDir, {
          recursive: true,
          verbatimSymlinks: true,
          filter: (src) => {
            if (src === localReal) return true;
            const base = path.basename(src);
            if (base === '.git' || base === '.idea' || base === 'node_modules') return false;
            const st = fs.lstatSync(src);
            if (st.isSymbolicLink()) {
              throw new Error(`Blocked symlink inside local plugin directory: ${path.relative(localReal, src)}`);
            }
            return true;
          },
        });
        verifyExtractedTree(preparedDir);
        archiveSha256 = computeDirectoryContentDigest(preparedDir, {
          excludeTopDirs: new Set(['.git']),
        });
      } else {
        throw new Error('Local install path must be a directory or .tgz/.tar.gz archive');
      }
    } else if (sourceKind === 'npm') {
      let resolved = await resolveNpmTarballUrl(spec, settings, {
        fetchImpl: req.fetchImpl,
        urlValidator: req.urlValidator,
      });
      npmName = resolved.pkgName;
      resolvedVersion = resolved.version;
      fs.mkdirSync(stagingRoot, { recursive: true });
      const tgzFile = path.join(stagingRoot, 'pkg.tgz');

      const downloadAndVerifyNpmTarball = async (info: typeof resolved): Promise<Buffer> => {
        const res = await fetchWithTimeout(info.tarballUrl, {
          timeoutMs: 45_000,
          ssrfSafe: true,
          fetchImpl: req.fetchImpl,
          urlValidator: req.urlValidator,
        });
        if (!res.ok) throw new Error(`Failed to download npm tarball (HTTP ${res.status})`);
        const data = await readResponseBufferWithLimit(res, MAX_TARBALL_DOWNLOAD_BYTES);
        if (info.integrity) {
          verifySriIntegrity(data, info.integrity);
        } else if (info.shasum && /^[0-9a-f]{40}$/i.test(info.shasum)) {
          const actualSha1 = createHash('sha1').update(data).digest('hex');
          if (actualSha1 !== info.shasum.toLowerCase()) {
            throw new Error('Tarball integrity verification failed (shasum mismatch) / 压缩包校验失败');
          }
        }
        return data;
      };

      let buf: Buffer;
      try {
        buf = await downloadAndVerifyNpmTarball(resolved);
      } catch (dlErr) {
        const { isCustom } = resolveEffectiveNpmRegistry(settings);
        const isIntegrityErr = dlErr instanceof Error && /integrity|shasum/i.test(dlErr.message);
        if (!isIntegrityErr && !isCustom && !resolved.usedOfficialFallback && resolved.registryUsed !== OFFICIAL_NPM_REGISTRY) {
          resolved = await resolveNpmTarballUrl(spec, settings, {
            fetchImpl: req.fetchImpl,
            urlValidator: req.urlValidator,
            forceOfficialRegistry: true,
          });
          npmName = resolved.pkgName;
          resolvedVersion = resolved.version;
          buf = await downloadAndVerifyNpmTarball(resolved);
        } else {
          throw dlErr;
        }
      }
      archiveSha256 = createHash('sha256').update(buf).digest('hex');
      fs.writeFileSync(tgzFile, buf);
      preparedDir = await extractTarballSafely(tgzFile, path.join(stagingRoot, 'extracted'));
    } else if (sourceKind === 'github') {
      const resolved = await resolveGithubArchiveUrl(spec, settings, { fetchImpl: req.fetchImpl });
      githubSlug = resolved.slug;
      fs.mkdirSync(stagingRoot, { recursive: true });
      const tgzFile = path.join(stagingRoot, 'repo.tgz');
      const { buffer } = await fetchGithubBuffer(resolved.archiveUrl, {
        region: settings.region,
        customProxy: settings.githubProxy,
        maxBytes: MAX_TARBALL_DOWNLOAD_BYTES,
      });
      archiveSha256 = createHash('sha256').update(buffer).digest('hex');
      fs.writeFileSync(tgzFile, buffer);
      preparedDir = await extractTarballSafely(tgzFile, path.join(stagingRoot, 'extracted'));
    } else if (sourceKind === 'tarball') {
      const safeTarballUrl = await assertSafeRemoteHttpsUrl(spec);
      tarballUrl = safeTarballUrl.toString();
      fs.mkdirSync(stagingRoot, { recursive: true });
      const tgzFile = path.join(stagingRoot, 'remote.tgz');
      const isGh = /^https:\/\/(github\.com|codeload\.github\.com|objects\.githubusercontent\.com)\//i.test(tarballUrl);
      const buffer = isGh
        ? (
            await fetchGithubBuffer(tarballUrl, {
              region: settings.region,
              customProxy: settings.githubProxy,
              maxBytes: MAX_TARBALL_DOWNLOAD_BYTES,
            })
          ).buffer
        : await (async () => {
            const r = await fetchWithTimeout(tarballUrl, {
              timeoutMs: 45_000,
              ssrfSafe: true,
              fetchImpl: req.fetchImpl,
            });
            if (!r.ok) throw new Error(`Tarball download failed with HTTP ${r.status}`);
            return readResponseBufferWithLimit(r, MAX_TARBALL_DOWNLOAD_BYTES);
          })();
      archiveSha256 = createHash('sha256').update(buffer).digest('hex');
      fs.writeFileSync(tgzFile, buffer);
      preparedDir = await extractTarballSafely(tgzFile, path.join(stagingRoot, 'extracted'));
    } else {
      throw new Error(`Unsupported install source kind: "${String(sourceKind)}"`);
    }

    const validated = validateExtractedPlugin(preparedDir);
    const dirName = sanitizeDirName(req.targetDir || validated.name);
    assertNotSelfPlugin(dirName, validated.name);
    finalTargetPath = path.join(pluginsDir, dirName);

    // Scan BEFORE installing dependencies or swapping into pluginsDir so newly discovered red-lines abort early
    const scan = scanPluginDirectory(preparedDir);
    req.onBeforeSwap?.({
      dir: dirName,
      name: validated.name,
      version: validated.version ?? resolvedVersion,
      scan,
      ...(archiveSha256 ? { archiveSha256 } : {}),
    });

    // Install runtime dependencies if package.json declares dependencies and node_modules isn't bundled
    if (validated.hasDependencies && !fs.existsSync(path.join(preparedDir, 'node_modules'))) {
      const npmExec = resolveNpmInvocation();
      const execNpm = req.runNpmCmd ?? runCmdAsync;
      const baseNpmArgs = [...npmExec.prefixArgs, 'install', '--omit=dev', '--no-audit', '--no-fund', '--no-package-lock'];
      if (!allowScripts) baseNpmArgs.push('--ignore-scripts');

      const registriesToTry: Array<string | null> = [];
      if (settings.npmRegistry?.trim()) {
        const cleanReg = validateSafeHttpsSettingUrl(settings.npmRegistry, 'npmRegistry');
        if (cleanReg) {
          if (!SAFE_CLI_REGISTRY_RE.test(cleanReg)) {
            throw new Error('Invalid npmRegistry: contains characters unsafe for CLI arguments');
          }
          await assertSafeRemoteHttpsUrl(cleanReg);
          registriesToTry.push(cleanReg);
        }
      } else if (settings.region === 'cn') {
        registriesToTry.push(CN_NPM_REGISTRY, OFFICIAL_NPM_REGISTRY);
      } else {
        registriesToTry.push(null);
      }

      // Install production dependencies using a clean minimal package.json (stripping devDependencies,
      // validating dependency/override specifiers) and removing any bundled .npmrc / stashing lockfiles.
      const pkgJsonPath = path.join(preparedDir, 'package.json');
      const originalPkgJsonRaw = fs.existsSync(pkgJsonPath) ? fs.readFileSync(pkgJsonPath, 'utf8') : null;
      const stashedLocks: Array<{ orig: string; stash: string }> = [];

      fs.mkdirSync(stagingRoot, { recursive: true });
      const emptyUserNpmrcPath = path.join(stagingRoot, '.empty-user-npmrc');
      const emptyGlobalNpmrcPath = path.join(stagingRoot, '.empty-global-npmrc');
      fs.writeFileSync(emptyUserNpmrcPath, '', { mode: 0o600 });
      fs.writeFileSync(emptyGlobalNpmrcPath, '', { mode: 0o600 });
      const npmEnv = buildIsolatedNpmEnv(emptyUserNpmrcPath, emptyGlobalNpmrcPath);

      // Remove any bundled .npmrc files inside preparedDir before invoking npm
      removeBundledNpmrcFiles(preparedDir);

      try {
        if (originalPkgJsonRaw !== null) {
          let parsedPkg: unknown;
          try {
            parsedPkg = parseJsonc(originalPkgJsonRaw);
          } catch (parseErr) {
            throw new Error(
              `Malformed package.json in plugin bundle: ${parseErr instanceof Error ? parseErr.message : String(parseErr)}`,
            );
          }
          if (!parsedPkg || typeof parsedPkg !== 'object' || Array.isArray(parsedPkg)) {
            throw new Error('package.json must be a JSON object');
          }
          const cleanPkg = buildCleanProdPackageJson(parsedPkg as Record<string, unknown>, allowScripts);
          fs.writeFileSync(pkgJsonPath, `${JSON.stringify(cleanPkg, null, 2)}\n`, 'utf8');
        }

        for (const lockName of ['package-lock.json', 'npm-shrinkwrap.json']) {
          const origLock = path.join(preparedDir, lockName);
          if (fs.existsSync(origLock)) {
            const stashLock = path.join(stagingRoot, `.stash-${lockName}`);
            fs.renameSync(origLock, stashLock);
            stashedLocks.push({ orig: origLock, stash: stashLock });
          }
        }

        let lastInstallRes: { ok: boolean; stdout: string; stderr: string; code: number } | null = null;
        for (let i = 0; i < registriesToTry.length; i += 1) {
          const reg = registriesToTry[i];
          const npmArgs = reg ? [...baseNpmArgs, `--registry=${reg}`] : [...baseNpmArgs];
          const installRes = await execNpm(npmExec.cmd, npmArgs, preparedDir, 180_000, {
            shell: npmExec.shell,
            env: npmEnv,
          });
          lastInstallRes = installRes;
          if (installRes.ok) break;

          const combinedOut = `${installRes.stderr}\n${installRes.stdout}`;
          const hasFallback = i + 1 < registriesToTry.length;
          if (hasFallback && isMirrorSyncFallbackError(combinedOut)) {
            // Clean partial node_modules left by the failed mirror attempt before retrying against official registry
            const partialNm = path.join(preparedDir, 'node_modules');
            if (fs.existsSync(partialNm)) {
              fs.rmSync(partialNm, { recursive: true, force: true });
            }
            store.log(
              'install',
              true,
              dirName,
              `npm mirror ${reg} failed (${redactText(combinedOut).slice(0, 120)}); retrying against ${registriesToTry[i + 1]}`,
            );
            continue;
          }
          break;
        }

        if (!lastInstallRes?.ok) {
          throw new Error(
            `npm install failed: ${redactText((lastInstallRes?.stderr || lastInstallRes?.stdout) ?? 'unknown error').slice(0, 400)}`,
          );
        }
      } finally {
        if (originalPkgJsonRaw !== null) {
          try {
            fs.writeFileSync(pkgJsonPath, originalPkgJsonRaw, 'utf8');
          } catch {
            // best effort restore
          }
        }
        for (const { orig, stash } of stashedLocks) {
          try {
            if (fs.existsSync(stash)) fs.renameSync(stash, orig);
          } catch {
            // best effort restore
          }
        }
      }
    }

    const lockPath = path.join(store.dataDir, '.locks', `${dirName}.lock`);
    const swapResult = await withFileLock(lockPath, async () => {
      // Use lstatSync check so broken symlinks at finalTargetPath are properly replaced
      const hadExisting = pathExistsOrSymlink(finalTargetPath);
      const existingStat = hadExisting ? fs.lstatSync(finalTargetPath) : null;
      const existingIsRealDir = Boolean(existingStat && existingStat.isDirectory() && !existingStat.isSymbolicLink());
      const prevManifest = loadInstalledManifest(store.dataDir, dirName);
      const newPackageFiles = listRegularFilesSafe(preparedDir, {
        excludeTopDirs: new Set(['.git', 'node_modules']),
      });
      const newAllFiles = listRegularFilesSafe(preparedDir, {
        excludeTopDirs: new Set(['.git']),
      });
      const preserveConfig = collectPreserveConfig(existingIsRealDir ? finalTargetPath : null, preparedDir);

      let replaceMode: 'fresh' | 'rename' | 'in-place' = hadExisting ? 'rename' : 'fresh';
      let preservedFiles: string[] = [];

      if (hadExisting) {
        backupPath = path.join(
          pluginsDir,
          `.agy-market-bak-${dirName}-${Date.now().toString(36)}-${randomBytes(6).toString('hex')}`,
        );
        try {
          await renameWithRetryAsync(finalTargetPath, backupPath, req.fsOps);
        } catch (renameErr) {
          if (existingIsRealDir && isLockError(renameErr)) {
            // Whole-directory rename is blocked on Windows (EBUSY/EPERM/EACCES, e.g. host file watchers
            // or running MCP process CWD): fall back to verified in-place per-file sync with rollback.
            const inPlaceBackup = backupPath;
            backupPath = null;
            const inPlaceRes = await syncDirectoryInPlace({
              srcDir: preparedDir,
              destDir: finalTargetPath,
              backupDir: inPlaceBackup,
              prevManifest,
              preserveConfig,
              fsOps: req.fsOps,
            });
            replaceMode = 'in-place';
            preservedFiles = inPlaceRes.preservedFiles;
          } else {
            backupPath = null;
            throw renameErr;
          }
        }
      }

      if (replaceMode !== 'in-place') {
        try {
          await renameWithRetryAsync(preparedDir, finalTargetPath, req.fsOps);
        } catch (swapErr) {
          if (backupPath && pathExistsOrSymlink(backupPath) && !pathExistsOrSymlink(finalTargetPath)) {
            try {
              await renameWithRetryAsync(backupPath, finalTargetPath, req.fsOps);
              backupPath = null;
            } catch {
              // preserve backupPath for manual recovery
            }
          }
          throw swapErr;
        }
      }

      try {
        if (replaceMode !== 'in-place' && backupPath && existingIsRealDir && pathExistsOrSymlink(backupPath)) {
          preservedFiles = restorePreservedFilesFromBackup({
            backupDir: backupPath,
            targetDir: finalTargetPath,
            newPackageFiles: new Set(newPackageFiles),
            prevManifest,
            preserveConfig,
          });
        }

        saveInstalledManifest(store.dataDir, dirName, newPackageFiles, newAllFiles);

        const now = new Date().toISOString();
        const prev = store.getManagedMeta(dirName);
        store.setManagedMeta({
          dir: dirName,
          pluginName: validated.name,
          installSource: sourceKind,
          installSpec: spec,
          npm: sourceKind === 'npm' ? npmName : undefined,
          github: githubSlug,
          tarball: tarballUrl,
          installedAt: prev?.installedAt ?? now,
          updatedAt: now,
          version: validated.version ?? resolvedVersion,
          catalogId: req.catalogPlugin?.id ?? prev?.catalogId,
        });
        store.clearDismissedUpdate(dirName);
        clearInstalledPluginCache();
        commitDone = true;
      } catch (postSwapErr) {
        // Roll back newly swapped targetDir -> restore original backupPath cleanly
        if (replaceMode !== 'in-place') {
          if (backupPath && pathExistsOrSymlink(backupPath)) {
            try {
              fs.mkdirSync(stagingRoot, { recursive: true });
              const failedSwapPath = path.join(stagingRoot, `rollback-new-${randomBytes(4).toString('hex')}`);
              if (pathExistsOrSymlink(finalTargetPath)) {
                await renameWithRetryAsync(finalTargetPath, failedSwapPath, req.fsOps);
              }
              if (!pathExistsOrSymlink(finalTargetPath)) {
                await renameWithRetryAsync(backupPath, finalTargetPath, req.fsOps);
                backupPath = null;
              }
            } catch {
              // Keep backupPath intact on disk — never delete uncommitted backup!
            }
          } else if (!hadExisting && pathExistsOrSymlink(finalTargetPath)) {
            try {
              fs.mkdirSync(stagingRoot, { recursive: true });
              await renameWithRetryAsync(
                finalTargetPath,
                path.join(stagingRoot, `rollback-fresh-${randomBytes(4).toString('hex')}`),
                req.fsOps,
              );
            } catch {
              // best effort cleanup of uncommitted fresh install
            }
          }
        }
        throw postSwapErr;
      }

      if (replaceMode !== 'in-place' && backupPath && pathExistsOrSymlink(backupPath)) {
        await removePathBestEffort(backupPath, req.fsOps);
        backupPath = null;
      }

      const preservedNote = preservedFiles.length > 0 ? `, preserved=${preservedFiles.length}` : '';
      store.log(
        'install',
        true,
        dirName,
        `${sourceKind}:${spec} v${validated.version ?? resolvedVersion ?? 'unknown'} (${replaceMode}${preservedNote})`,
      );
      return { hadExisting, replaceMode, preservedFiles };
    });

    return {
      dir: dirName,
      name: validated.name,
      version: validated.version ?? resolvedVersion,
      targetPath: finalTargetPath,
      sourceKind,
      spec,
      scan,
      replacedExisting: swapResult.hadExisting,
      replaceMode: swapResult.replaceMode,
      preservedFiles: swapResult.preservedFiles,
      customizationLink: `[${validated.name}](customization://${dirName})`,
    };
  } catch (err) {
    store.log('install', false, req.targetDir ?? req.spec, err instanceof Error ? err.message : String(err));
    throw err;
  } finally {
    if (pathExistsOrSymlink(stagingRoot)) {
      try {
        fs.rmSync(stagingRoot, { recursive: true, force: true });
      } catch {
        // leave for diagnostics cleanup
      }
    }
    if (backupPath && pathExistsOrSymlink(backupPath)) {
      if (!commitDone) {
        if (finalTargetPath && !pathExistsOrSymlink(finalTargetPath)) {
          try {
            fs.renameSync(backupPath, finalTargetPath);
          } catch {
            // Preserve uncommitted backup on disk for recovery
          }
        }
      } else {
        try {
          removeExistingPath(backupPath);
        } catch {
          // leave for diagnostics cleanup
        }
      }
    }
  }
}

export async function uninstallPlugin(
  store: MarketStore,
  dir: string,
): Promise<{ dir: string; removedPath: string }> {
  if (isSelfPluginName(dir)) {
    throw new Error(
      'Refusing to uninstall agy-market from inside itself; use CLI `agy-market uninstall` or Antigravity Customizations.',
    );
  }
  const cleanDir = sanitizeDirName(dir);
  if (isSelfPluginName(cleanDir)) {
    throw new Error(
      'Refusing to uninstall agy-market from inside itself; use CLI `agy-market uninstall` or Antigravity Customizations.',
    );
  }
  const lockPath = path.join(store.dataDir, '.locks', `${cleanDir}.lock`);
  return withFileLock(lockPath, async () => {
    const targetPath = path.join(store.pluginsDir, cleanDir);
    let stat: fs.Stats;
    try {
      stat = fs.lstatSync(targetPath);
    } catch {
      throw new Error(`Plugin directory "${cleanDir}" is not installed`);
    }
    if (stat.isSymbolicLink() || stat.isFile()) {
      fs.unlinkSync(targetPath);
    } else {
      fs.rmSync(targetPath, { recursive: true, force: true, maxRetries: 4, retryDelay: 120 });
    }
    removeInstalledManifest(store.dataDir, cleanDir);
    store.removePluginMetadata(cleanDir);
    clearInstalledPluginCache();
    store.log('uninstall', true, cleanDir, 'removed plugin directory');
    return { dir: cleanDir, removedPath: targetPath };
  });
}

async function runWithConcurrency<T>(
  items: readonly T[],
  limit: number,
  worker: (item: T) => Promise<void>,
): Promise<void> {
  const maxWorkers = Math.max(1, Math.min(limit, items.length));
  let idx = 0;
  const runners: Promise<void>[] = [];
  for (let w = 0; w < maxWorkers; w += 1) {
    runners.push(
      (async () => {
        while (true) {
          const current = idx;
          idx += 1;
          if (current >= items.length) break;
          await worker(items[current]!);
        }
      })(),
    );
  }
  await Promise.all(runners);
}

export async function checkPluginUpdates(
  store: MarketStore,
  installed: InstalledPlugin[],
  opts?: { fetchImpl?: typeof fetch },
): Promise<UpdateCheckItem[]> {
  const state = store.getStateReadonly();
  const settings = state.settings;
  let npmRegistryInfo: { registry: string; isCustom: boolean } | null = null;
  try {
    npmRegistryInfo = resolveEffectiveNpmRegistry(settings);
    if (npmRegistryInfo.isCustom) {
      await assertSafeRemoteHttpsUrl(npmRegistryInfo.registry);
    }
  } catch {
    npmRegistryInfo = null;
  }
  const ghHeaders = githubApiHeaders();

  const checkable = installed.filter((p) => !p.isSelf && p.dir.toLowerCase() !== 'agy-market');
  const results: UpdateCheckItem[] = [];

  await runWithConcurrency(checkable, UPDATE_CHECK_CONCURRENCY, async (plugin) => {
    if (!plugin.version) return;
    if (plugin.npm && npmRegistryInfo) {
      const candidateRegistries =
        !npmRegistryInfo.isCustom && npmRegistryInfo.registry !== OFFICIAL_NPM_REGISTRY
          ? [npmRegistryInfo.registry, OFFICIAL_NPM_REGISTRY]
          : [npmRegistryInfo.registry];

      for (const reg of candidateRegistries) {
        try {
          const url = `${reg}/${encodeURIComponent(plugin.npm)}`;
          if (npmRegistryInfo.isCustom) {
            await assertSafeRemoteHttpsUrl(url);
          }
          const res = await fetchWithTimeout(url, {
            timeoutMs: 8_000,
            headers: { Accept: 'application/vnd.npm.install-v1+json' },
            ssrfSafe: npmRegistryInfo.isCustom ? true : 'redirects',
            fetchImpl: opts?.fetchImpl,
          });
          if (res.ok) {
            const doc = (await res.json()) as { 'dist-tags'?: Record<string, string>; version?: string };
            const latest = doc['dist-tags']?.latest ?? doc.version;
            if (typeof latest === 'string' && latest.trim()) {
              const latestVer = latest.trim();
              const updateAvailable = compareSemver(latestVer, plugin.version) > 0;
              results.push({
                dir: plugin.dir,
                name: plugin.name,
                currentVersion: plugin.version,
                latestVersion: latestVer,
                source: 'npm',
                updateAvailable,
                dismissed: state.dismissedUpdates[plugin.dir] === latestVer,
                changelogUrl:
                  plugin.github && isValidGithubSlug(plugin.github)
                    ? `https://github.com/${plugin.github}/releases`
                    : `https://www.npmjs.com/package/${plugin.npm}?activeTab=versions`,
                installSpec: plugin.npm,
              });
              return;
            }
          } else {
            try {
              await res.body?.cancel();
            } catch {
              // ignore
            }
          }
        } catch {
          // try next candidate registry or fallback to github below
        }
      }
    }
    if (plugin.github && isValidGithubSlug(plugin.github)) {
      try {
        const res = await fetchWithTimeout(`https://api.github.com/repos/${plugin.github}/releases/latest`, {
          timeoutMs: 8_000,
          headers: ghHeaders,
          ssrfSafe: 'redirects',
          fetchImpl: opts?.fetchImpl,
        });
        if (res.ok) {
          const rel = (await res.json()) as { tag_name?: string; html_url?: string };
          if (rel.tag_name) {
            const latest = rel.tag_name.replace(/^v/i, '');
            const updateAvailable = compareSemver(latest, plugin.version) > 0;
            results.push({
              dir: plugin.dir,
              name: plugin.name,
              currentVersion: plugin.version,
              latestVersion: latest,
              source: 'github',
              updateAvailable,
              dismissed: state.dismissedUpdates[plugin.dir] === latest,
              changelogUrl: rel.html_url ?? `https://github.com/${plugin.github}/releases`,
              installSpec: `${plugin.github}#${rel.tag_name}`,
            });
          }
        } else {
          try {
            await res.body?.cancel();
          } catch {
            // ignore
          }
        }
      } catch {
        // ignore network failure per plugin
      }
    }
  });

  store.setLastUpdateCheck(new Date().toISOString());
  results.sort((a, b) => Number(b.updateAvailable) - Number(a.updateAvailable) || a.name.localeCompare(b.name));
  return results;
}
