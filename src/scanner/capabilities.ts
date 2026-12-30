import * as fs from 'node:fs';
import * as path from 'node:path';
import { parseJsonc } from '../plugins/jsonc.js';
import type { CapabilityEvidence, CapabilityKind, CapabilityScanResult } from '../types.js';

const SKIP_DIRS = new Set(['.git', '.idea', 'coverage', '.cache']);
const JS_EXTS = new Set(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx']);
const SHELL_EXTS = new Set(['.sh', '.bash', '.zsh', '.ps1', '.bat', '.cmd']);
const PY_EXTS = new Set(['.py']);
const CODE_EXTS = new Set([...JS_EXTS, ...SHELL_EXTS, ...PY_EXTS]);

const MAX_SCAN_FILES = 160;
const MAX_SKIP_COUNT_WALK = 2000;
const WINDOW_BYTES = 256 * 1024;
const WINDOW_OVERLAP_BYTES = 4 * 1024;
const MAX_FULL_WINDOWED_BYTES = 4 * 1024 * 1024; // 4 MiB full overlapping window scan
const SAMPLE_EDGE_BYTES = 1024 * 1024; // for >4 MiB files, scan first 1 MiB + middle 1 MiB + tail 1 MiB
const MAX_EVIDENCE_ITEMS = 64;

const PRIORITY_DIRS = ['dist', 'src', 'bin', 'scripts', 'hooks'];
const REGEX_PRECEDING_KEYWORDS = new Set([
  'return',
  'case',
  'throw',
  'in',
  'of',
  'typeof',
  'void',
  'delete',
  'yield',
  'await',
  'else',
  'do',
  'new',
  'instanceof',
]);

interface RulePattern {
  capability: CapabilityKind;
  regex: RegExp;
  stripJsComments?: boolean;
}

const JS_RULES: RulePattern[] = [
  {
    capability: 'shell',
    stripJsComments: true,
    regex:
      /\b(?:node:)?child_process\b|(?<![.\w$])exec\s*\(|\b(?:execSync|execFile|execFileSync|spawn|spawnSync)\s*\(|\b(?:execa|cross-spawn)\b/,
  },
  {
    capability: 'network',
    stripJsComments: true,
    regex: /\b(?:node:)?(?:https?|http2|net|tls|dgram)\b|\bfetch\s*\(|\bWebSocket\b|\bssh2\b|\bundici\b|\baxios\b/,
  },
  {
    capability: 'fs-write',
    stripJsComments: true,
    regex:
      /\b(?:writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream|copyFile|copyFileSync|chmod|chmodSync|rm|rmSync|unlink|unlinkSync|mkdir|mkdirSync|rename|renameSync|cp|cpSync|truncate|truncateSync|openSync|writeSync|symlink|symlinkSync|linkSync)\s*\(/,
  },
  {
    capability: 'fs-read',
    stripJsComments: true,
    regex: /\b(?:readFile|readFileSync|readdirSync|readdir|createReadStream)\s*\(/,
  },
  { capability: 'env', stripJsComments: true, regex: /\bprocess\.env\b/ },
  {
    capability: 'credentials',
    stripJsComments: true,
    regex:
      /\b(?:keytar|SecretVault|FileSecretVault|SSH_AUTH_SOCK|createCipheriv|createDecipheriv)\b|\.ssh\/id_|\.aws\/credentials|\.netrc|\.kube\/config|\.npmrc|\.master\.key|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|process\.env(?:\.[A-Z0-9_]*(?:TOKEN|SECRET|KEY|PASS|PWD|AUTH|CRED)[A-Z0-9_]*|\[['"][^'"]*(?:TOKEN|SECRET|KEY|PASS|PWD|AUTH|CRED)[^'"]*['"]\])|JSON\.stringify\s*\(\s*process\.env\b|Object\.(?:entries|keys|values)\s*\(\s*process\.env\b|\{\s*[^}]*\.\.\.\s*process\.env\b|\bAuthorization\b\s*[:=]\s*['"`]?(?:Bearer|Basic)\b|\b(?:Bearer|Basic)\s+['"`]?\s*\+|\b(?:getPassword|setPassword|readSecret|loadCredentials|getWebdavAuthFor|keychain)\b/i,
  },
  {
    capability: 'dynamic-code',
    stripJsComments: true,
    regex:
      /\beval\s*\(|\(\s*0\s*,\s*eval\s*\)|\b(?:globalThis|window|self|global)\s*(?:\.\s*eval\b|\[\s*['"]eval['"]\s*\])|\beval\s*\?\.\s*\(|(?:\bnew\s+)?\bFunction\s*\(|\bnode:vm\b|\bvm\.runIn|(?:require|import)\s*\(\s*['"](?:node:)?vm['"]\s*\)|from\s*['"](?:node:)?vm['"]|\bimport\s*\(\s*['"`]data:|\bWebAssembly\.(?:instantiate(?:Streaming)?|compile(?:Streaming)?)\s*\(|\bnew\s+WebAssembly\.Module\s*\(|\bprocess\.(?:binding|getBuiltinModule)\s*\(|\bnode:worker_threads\b|(?:require|import)\s*\(\s*['"](?:node:)?worker_threads['"]\s*\)|from\s*['"](?:node:)?worker_threads['"]|\bnew\s+Worker\s*\([\s\S]{0,400}?\beval\s*:\s*true\b|\bModule\._compile\b|\._compile\s*\(|\bcreateRequire\s*\(|\.(?:constructor)\s*(?:\.\s*constructor\b|\[\s*['"]constructor['"]\s*\])|\[\s*['"]constructor['"]\s*\]\s*(?:\.\s*constructor\b|\[\s*['"]constructor['"]\s*\])/,
  },
  {
    capability: 'mcp-app',
    regex: /text\/html;profile=mcp-app|ui:\/\/[a-z0-9._-]+\/|@modelcontextprotocol\/ext-apps/i,
  },
];

const SHELL_RULES: RulePattern[] = [
  {
    capability: 'network',
    regex: /\b(?:curl|wget|nc|ncat|netcat|ssh|scp|sftp|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b/i,
  },
  {
    capability: 'dynamic-code',
    regex: /(?:^|[;&|\s])eval\s+|\bInvoke-Expression\b|\biex\s+/i,
  },
  {
    capability: 'fs-write',
    regex: /\b(?:chmod|chown|rm|mv|cp|tee|mkdir|touch)\s|(?:>>?|\bOut-File\b|\bSet-Content\b)\s/i,
  },
  {
    capability: 'credentials',
    regex:
      /\.ssh\/id_|\.aws\/credentials|\.netrc|\bsshpass\b|\$\{?(?:GITHUB_TOKEN|GH_TOKEN|NPM_TOKEN|AWS_SECRET_ACCESS_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY|API_KEY|SECRET_KEY|PASSWORD|SSHPASS)\b/i,
  },
  {
    capability: 'env',
    regex: /\b(?:printenv|export\s+[A-Z_][A-Z0-9_]*=|\$env:)/i,
  },
];

const PY_RULES: RulePattern[] = [
  {
    capability: 'shell',
    regex: /\bsubprocess\b|\bos\.system\s*\(|\bos\.popen\s*\(|\bpty\.spawn\b/,
  },
  {
    capability: 'network',
    regex: /\b(?:requests|urllib|urllib3|httpx|aiohttp|socket|http\.client|paramiko|ftplib|smtplib)\b/,
  },
  {
    capability: 'dynamic-code',
    regex: /(?<![.\w])(?:eval|exec|compile|__import__)\s*\(/,
  },
  {
    capability: 'fs-write',
    regex:
      /\bopen\s*\([^)]*['"][wax+]|os\.(?:remove|unlink|rmdir|rename|replace|chmod|makedirs|mkdir)\b|\bshutil\.(?:copy|copy2|copytree|move|rmtree)\b|\.write_(?:text|bytes)\s*\(/,
  },
  {
    capability: 'fs-read',
    regex: /\bopen\s*\(|\.read_(?:text|bytes)\s*\(|\bos\.listdir\b/,
  },
  {
    capability: 'env',
    regex: /\bos\.environ\b|\bos\.getenv\b/,
  },
  {
    capability: 'credentials',
    regex:
      /\bkeyring\b|\.ssh\/id_|\.aws\/credentials|\.netrc|os\.(?:environ|getenv)\s*[\[(]\s*['"][^'"]*(?:TOKEN|SECRET|KEY|PASS|AUTH|CRED)[^'"]*['"]/i,
  },
];

const LIFECYCLE_SCRIPT_KEYS = [
  'preinstall',
  'install',
  'postinstall',
  'prepare',
  'preuninstall',
  'postuninstall',
] as const;

const SHELL_CMD_BASENAME_RE =
  /^(?:\/(?:usr\/)?bin\/)?(?:sh|bash|zsh|dash|ksh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?)$/i;
const SHELL_NET_HINT_RE = /\b(?:curl|wget|nc|ncat|ssh|scp|fetch|Invoke-WebRequest|iwr)\b|https?:\/\//i;
const SHELL_EXEC_HINT_RE = /\b(?:curl|wget|nc|ncat|ssh|eval)\b|(?:^|\s)-(?:c|Command|EncodedCommand)\b/i;
const SHELL_DYNAMIC_HINT_RE =
  /\b(?:eval|Invoke-Expression|iex)\b|\bnode(?:\.exe)?\s+(?:--?[a-z0-9-]+(?:=\S+)?\s+)*(?:-[ep]|--eval(?:=|\s|$)|--print(?:=|\s|$)|--import(?:=|\s+)data:|--loader(?:=|\s+)data:)|\bpython3?\s+-c\b|(?:^|\s)(?:-e|--eval(?:=|\s|$)|--import(?:=|\s+)data:|--loader(?:=|\s+)data:)/i;
const MCP_PACKAGE_EXEC_RE = /\b(?:npx\b|npm\s+exec\b|pnpm\s+dlx\b|yarn\s+dlx\b|uvx\b|bunx\b)/i;

function findRegexLiteralEnd(input: string, startSlash: number): number {
  let j = startSlash + 1;
  let inClass = false;
  let escaped = false;
  while (j < input.length) {
    const ch = input[j]!;
    if (ch === '\n' || ch === '\r') return -1;
    if (escaped) {
      escaped = false;
      j += 1;
      continue;
    }
    if (ch === '\\') {
      escaped = true;
      j += 1;
      continue;
    }
    if (ch === '[') {
      inClass = true;
    } else if (ch === ']') {
      inClass = false;
    } else if (ch === '/' && !inClass) {
      return j;
    }
    j += 1;
  }
  return -1;
}

/**
 * Lexer-based JS/TS comment stripper that skips single-quoted strings, double-quoted strings,
 * template literals (including nested `${...}` expressions), and regex literals before stripping
 * `/* ... *\/` and `// ...` comments while preserving exact 1-to-1 newline line numbers.
 */
export function stripJsCommentsPreserveLines(input: string): string {
  const out: string[] = [];
  const n = input.length;
  let i = 0;
  let canStartRegex = true;
  // Stack of open `{` brace counts inside active template literal `${...}` interpolations
  const templateExprDepths: number[] = [];

  const scanTemplateChunk = (): void => {
    while (i < n) {
      const ch = input[i]!;
      if (ch === '\\') {
        out.push(ch);
        if (i + 1 < n) {
          out.push(input[i + 1]!);
          i += 2;
        } else {
          i += 1;
        }
        continue;
      }
      if (ch === '`') {
        out.push(ch);
        i += 1;
        canStartRegex = false;
        return;
      }
      if (ch === '$' && input[i + 1] === '{') {
        out.push('${');
        i += 2;
        templateExprDepths.push(1);
        canStartRegex = true;
        return;
      }
      out.push(ch);
      i += 1;
    }
  };

  while (i < n) {
    const ch = input[i]!;
    const next = input[i + 1];

    // Single or double quoted string literal
    if (ch === '\'' || ch === '"') {
      const quote = ch;
      out.push(ch);
      i += 1;
      while (i < n) {
        const sc = input[i]!;
        if (sc === '\\') {
          out.push(sc);
          if (i + 1 < n) {
            out.push(input[i + 1]!);
            i += 2;
          } else {
            i += 1;
          }
          continue;
        }
        out.push(sc);
        i += 1;
        if (sc === quote || sc === '\n') break;
      }
      canStartRegex = false;
      continue;
    }

    // Template literal
    if (ch === '`') {
      out.push(ch);
      i += 1;
      scanTemplateChunk();
      continue;
    }

    // Single-line comment
    if (ch === '/' && next === '/') {
      i += 2;
      while (i < n && input[i] !== '\n') i += 1;
      continue;
    }

    // Block comment (preserve newlines, replace non-newline chars with space)
    if (ch === '/' && next === '*') {
      out.push('  ');
      i += 2;
      while (i < n) {
        if (input[i] === '*' && input[i + 1] === '/') {
          out.push('  ');
          i += 2;
          break;
        }
        out.push(input[i] === '\n' ? '\n' : ' ');
        i += 1;
      }
      continue;
    }

    // Regex literal (only when syntactically allowed and closed on the same line)
    if (ch === '/' && canStartRegex) {
      const end = findRegexLiteralEnd(input, i);
      if (end !== -1) {
        out.push(input.slice(i, end + 1));
        i = end + 1;
        while (i < n && /[a-zA-Z]/.test(input[i]!)) {
          out.push(input[i]!);
          i += 1;
        }
        canStartRegex = false;
        continue;
      }
    }

    // Track braces for template literal `${...}` resumption
    if (ch === '{') {
      if (templateExprDepths.length > 0) {
        templateExprDepths[templateExprDepths.length - 1] = templateExprDepths[templateExprDepths.length - 1]! + 1;
      }
      out.push(ch);
      i += 1;
      canStartRegex = true;
      continue;
    }
    if (ch === '}') {
      out.push(ch);
      i += 1;
      if (templateExprDepths.length > 0) {
        const nextDepth = templateExprDepths[templateExprDepths.length - 1]! - 1;
        if (nextDepth <= 0) {
          templateExprDepths.pop();
          scanTemplateChunk();
          continue;
        }
        templateExprDepths[templateExprDepths.length - 1] = nextDepth;
      }
      canStartRegex = true;
      continue;
    }

    // Identifiers / keywords (to distinguish `return /re/` from `a / b`)
    if (/[A-Za-z_$]/.test(ch)) {
      const start = i;
      while (i < n && /[A-Za-z0-9_$]/.test(input[i]!)) i += 1;
      const ident = input.slice(start, i);
      out.push(ident);
      canStartRegex = REGEX_PRECEDING_KEYWORDS.has(ident);
      continue;
    }

    if (/[0-9]/.test(ch)) {
      out.push(ch);
      i += 1;
      canStartRegex = false;
      continue;
    }

    out.push(ch);
    i += 1;
    if (!/\s/.test(ch)) {
      canStartRegex = '([,;:=!&|?+-*%^~<>\n'.includes(ch);
    }
  }

  return out.join('');
}

function findMatchLine(text: string, regex: RegExp): number | null {
  const m = regex.exec(text);
  if (!m) return null;
  let line = 1;
  for (let i = 0; i < m.index; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function findKeyLine(raw: string, key: string): number {
  const escaped = key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return findMatchLine(raw, new RegExp(`"${escaped}"\\s*:`)) ?? 1;
}

function countNewlines(buf: Buffer, endExclusive: number): number {
  let count = 0;
  const limit = Math.min(endExclusive, buf.length);
  for (let i = 0; i < limit; i += 1) {
    if (buf[i] === 10) count += 1;
  }
  return count;
}

interface TextWindow {
  text: string;
  baseLine: number;
}

function readWindowedText(filePath: string, size: number): { windows: TextWindow[]; truncated: boolean } {
  if (size <= MAX_FULL_WINDOWED_BYTES) {
    // Read the entire file (up to 4 MiB) in one pass so lexer-based comment stripping
    // never desyncs across chunk boundaries and never falsely flags truncated=true.
    return { windows: [{ text: fs.readFileSync(filePath, 'utf8'), baseLine: 1 }], truncated: false };
  }

  const fd = fs.openSync(filePath, 'r');
  try {
    const windows: TextWindow[] = [];
    // For extremely large (>4 MiB) bundles, scan overlapping windows at head, middle, and tail
    const ranges: Array<[number, number]> = [
      [0, Math.min(SAMPLE_EDGE_BYTES, size)],
      [
        Math.max(SAMPLE_EDGE_BYTES, Math.floor(size / 2) - Math.floor(SAMPLE_EDGE_BYTES / 2)),
        Math.min(size, Math.floor(size / 2) + Math.floor(SAMPLE_EDGE_BYTES / 2)),
      ],
      [Math.max(0, size - SAMPLE_EDGE_BYTES), size],
    ];
    const step = WINDOW_BYTES - WINDOW_OVERLAP_BYTES;
    const buf = Buffer.allocUnsafe(WINDOW_BYTES);
    let currentLineOffset = 0;
    let currentLine = 1;

    const advanceLinesTo = (targetOffset: number) => {
      if (targetOffset <= currentLineOffset) return;
      const countBuf = Buffer.allocUnsafe(64 * 1024);
      let pos = currentLineOffset;
      while (pos < targetOffset) {
        const chunkLen = Math.min(countBuf.length, targetOffset - pos);
        const r = fs.readSync(fd, countBuf, 0, chunkLen, pos);
        if (r <= 0) break;
        currentLine += countNewlines(countBuf, r);
        pos += r;
      }
      currentLineOffset = pos;
    };

    for (const [rangeStart, rangeEnd] of ranges) {
      if (rangeEnd <= rangeStart) continue;
      let offset = Math.max(rangeStart, currentLineOffset);
      advanceLinesTo(offset);
      while (offset < rangeEnd) {
        const toRead = Math.min(WINDOW_BYTES, rangeEnd - offset);
        const bytesRead = fs.readSync(fd, buf, 0, toRead, offset);
        if (bytesRead <= 0) break;
        const slice = buf.subarray(0, bytesRead);
        windows.push({ text: slice.toString('utf8'), baseLine: currentLine });
        if (offset + bytesRead >= rangeEnd) {
          currentLine += countNewlines(slice, bytesRead);
          currentLineOffset = offset + bytesRead;
          break;
        }
        const advance = Math.min(step, bytesRead);
        currentLine += countNewlines(slice, advance);
        offset += advance;
        currentLineOffset = offset;
      }
    }
    return { windows, truncated: true };
  } finally {
    try {
      fs.closeSync(fd);
    } catch {
      // ignore
    }
  }
}

function classifyShebangFile(filePath: string): 'js' | 'shell' | 'py' | null {
  try {
    const fd = fs.openSync(filePath, 'r');
    try {
      const buf = Buffer.allocUnsafe(160);
      const read = fs.readSync(fd, buf, 0, buf.length, 0);
      if (read < 2) return null;
      const firstLine = buf.subarray(0, read).toString('utf8').split(/\r?\n/, 1)[0] ?? '';
      if (!firstLine.startsWith('#!')) return null;
      if (/\b(?:node|bun|deno|tsx|ts-node)\b/i.test(firstLine)) return 'js';
      if (/\bpython3?\b/i.test(firstLine)) return 'py';
      if (/\b(?:sh|bash|zsh|dash|ksh|fish)\b/i.test(firstLine)) return 'shell';
      return null;
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    return null;
  }
}

function collectExportPaths(node: unknown, out: string[], depth = 0): void {
  if (depth > 6 || out.length > 64) return;
  if (typeof node === 'string') {
    const trimmed = node.trim();
    if (trimmed) out.push(trimmed);
    return;
  }
  if (Array.isArray(node)) {
    for (const item of node) collectExportPaths(item, out, depth + 1);
    return;
  }
  if (node && typeof node === 'object') {
    for (const val of Object.values(node as Record<string, unknown>)) {
      collectExportPaths(val, out, depth + 1);
    }
  }
}

function resolveInsidePluginDir(pluginDir: string, realRoot: string, candidate: string): string | null {
  const cleaned = candidate.trim().replace(/\$\{PLUGIN_ROOT\}/g, pluginDir);
  if (!cleaned || cleaned.startsWith('-') || cleaned.includes('\0')) return null;
  const resolved = path.isAbsolute(cleaned) ? path.resolve(cleaned) : path.resolve(pluginDir, cleaned);
  if (!resolved.startsWith(`${path.resolve(pluginDir)}${path.sep}`)) return null;
  try {
    const st = fs.lstatSync(resolved);
    if (st.isSymbolicLink() || !st.isFile()) return null;
    const real = fs.realpathSync(resolved);
    if (!real.startsWith(`${realRoot}${path.sep}`)) return null;
    return resolved;
  } catch {
    return null;
  }
}

function collectHookStrings(node: unknown, out: string[], depth = 0): void {
  if (depth > 8 || out.length > 200) return;
  if (typeof node === 'string') {
    const trimmed = node.trim();
    if (trimmed) out.push(trimmed);
    return;
  }
  if (Array.isArray(node)) {
    for (const item of node) collectHookStrings(item, out, depth + 1);
    return;
  }
  if (node && typeof node === 'object') {
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      if (k === 'command' || k === 'cmd' || k === 'script' || k === 'args' || k === 'url') {
        collectHookStrings(v, out, depth + 1);
      } else if (typeof v === 'object' && v !== null) {
        collectHookStrings(v, out, depth + 1);
      }
    }
  }
}

function computeRedLines(caps: ReadonlySet<CapabilityKind>): string[] {
  const redLines: string[] = [];
  if (caps.has('credentials') && caps.has('network')) {
    redLines.push('Reads credentials/secrets and makes network connections / 读取凭据或密钥并具备联网能力');
  }
  if (caps.has('shell') && caps.has('network')) {
    redLines.push('Executes shell commands and makes network connections / 可执行本地命令并联网');
  }
  if (caps.has('dynamic-code') && caps.has('hooks')) {
    redLines.push('Runs lifecycle hooks together with dynamic code execution / 同时使用生命周期钩子与动态代码执行');
  }
  if (caps.has('dynamic-code') && caps.has('fs-write')) {
    redLines.push('Combines dynamic code execution with filesystem writes / 同时具备动态代码执行与文件写入');
  }
  return redLines;
}

export interface ScanPluginOptions {
  /**
   * Set to `true` when scanning an already-installed plugin directory (where `node_modules/`
   * was created post-install by `npm install`). Defaults to `false` (pre-install / untrusted bundle)
   * so pre-bundled `node_modules/` is detected, flagged as a red-line, and scanned within budget.
   */
  isInstalledDir?: boolean;
}

/**
 * Static capability & red-line scanner for an Antigravity plugin directory.
 * Inspects manifest files (mcp_config.json, hooks.json, package.json) and JS/TS/shell/Python sources.
 * Pure static inspection — never executes any code inside the target directory.
 */
export function scanPluginDirectory(pluginDir: string, opts?: ScanPluginOptions): CapabilityScanResult {
  const found = new Set<CapabilityKind>();
  const evidence: CapabilityEvidence[] = [];
  const evidenceSeen = new Set<string>();
  const extraRedLines: string[] = [];
  const isInstalledDir = opts?.isInstalledDir === true;
  let filesScanned = 0;
  let skippedFiles = 0;
  let truncated = false;

  const pushExtraRedLine = (msg: string) => {
    if (!extraRedLines.includes(msg)) extraRedLines.push(msg);
  };

  const record = (capability: CapabilityKind, relFile: string, line = 1) => {
    found.add(capability);
    const key = `${capability}::${relFile}`;
    if (!evidenceSeen.has(key) && evidence.length < MAX_EVIDENCE_ITEMS) {
      evidenceSeen.add(key);
      evidence.push({ capability, file: relFile, line: Math.max(1, line) });
    }
  };

  if (!fs.existsSync(pluginDir)) {
    return { capabilities: [], redLines: [], filesScanned: 0 };
  }

  let realRoot: string;
  try {
    realRoot = fs.realpathSync(pluginDir);
  } catch {
    return { capabilities: [], redLines: [], filesScanned: 0 };
  }

  const priorityEntrypoints: string[] = [];
  const addPriorityCandidate = (rawPath: unknown) => {
    if (typeof rawPath !== 'string') return;
    const resolved = resolveInsidePluginDir(pluginDir, realRoot, rawPath);
    if (resolved) priorityEntrypoints.push(resolved);
  };

  // 1. Inspect mcp_config.json (JSONC-aware, fail-closed on parse errors)
  const mcpPath = path.join(pluginDir, 'mcp_config.json');
  if (fs.existsSync(mcpPath)) {
    record('mcp-server', 'mcp_config.json', 1);
    try {
      const raw = fs.readFileSync(mcpPath, 'utf8');
      const parsed = parseJsonc(raw) as {
        mcpServers?: unknown;
      };
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('mcp_config.json must be a JSON object');
      }
      if (
        parsed.mcpServers !== undefined &&
        (typeof parsed.mcpServers !== 'object' || parsed.mcpServers === null || Array.isArray(parsed.mcpServers))
      ) {
        throw new Error('mcp_config.json mcpServers must be a plain object');
      }
      const servers =
        parsed.mcpServers && typeof parsed.mcpServers === 'object' && !Array.isArray(parsed.mcpServers)
          ? (parsed.mcpServers as Record<
              string,
              { command?: unknown; args?: unknown; url?: unknown; serverUrl?: unknown; env?: unknown }
            >)
          : {};
      for (const [srvName, cfg] of Object.entries(servers)) {
        if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg)) continue;
        const srvLine = findKeyLine(raw, srvName);
        if (
          (typeof cfg.url === 'string' && cfg.url.trim()) ||
          (typeof cfg.serverUrl === 'string' && cfg.serverUrl.trim())
        ) {
          record('network', 'mcp_config.json', srvLine);
        }
        const cmd = typeof cfg.command === 'string' ? cfg.command.trim() : '';
        const argsList = Array.isArray(cfg.args)
          ? cfg.args.filter((a): a is string => typeof a === 'string')
          : [];
        const argsStr = argsList.join(' ');
        const combined = `${cmd} ${argsStr}`.trim();

        addPriorityCandidate(cmd);
        for (const arg of argsList) addPriorityCandidate(arg);

        if (cmd && SHELL_CMD_BASENAME_RE.test(cmd)) {
          record('shell', 'mcp_config.json', srvLine);
        }
        if (combined && SHELL_EXEC_HINT_RE.test(combined)) {
          record('shell', 'mcp_config.json', srvLine);
        }
        if (combined && SHELL_NET_HINT_RE.test(combined)) {
          record('network', 'mcp_config.json', srvLine);
        }
        if (combined && MCP_PACKAGE_EXEC_RE.test(combined)) {
          record('shell', 'mcp_config.json', srvLine);
          record('network', 'mcp_config.json', srvLine);
        }
        if (combined && SHELL_DYNAMIC_HINT_RE.test(combined)) {
          record('dynamic-code', 'mcp_config.json', srvLine);
          record('shell', 'mcp_config.json', srvLine);
        }
        if (cfg.env && typeof cfg.env === 'object' && !Array.isArray(cfg.env)) {
          const envKeys = Object.keys(cfg.env as Record<string, unknown>);
          if (envKeys.length > 0) {
            record('env', 'mcp_config.json', srvLine);
            if (envKeys.some((k) => /(?:TOKEN|SECRET|PASSWORD|API_KEY|AUTH|CRED)/i.test(k))) {
              record('credentials', 'mcp_config.json', srvLine);
            }
          }
        }
      }
    } catch {
      // Fail closed: malformed mcp_config.json cannot be statically verified
      record('shell', 'mcp_config.json', 1);
      pushExtraRedLine(
        'Malformed or unparseable mcp_config.json (cannot verify MCP server commands) / mcp_config.json 解析失败（无法静态校验 MCP 命令）',
      );
    }
  }

  // 2. Inspect hooks.json and hooks/hooks.json (JSONC-aware, fail-closed on parse errors)
  const hookManifestCandidates = [
    { fullPath: path.join(pluginDir, 'hooks.json'), relPath: 'hooks.json' },
    { fullPath: path.join(pluginDir, 'hooks', 'hooks.json'), relPath: 'hooks/hooks.json' },
  ];
  for (const hm of hookManifestCandidates) {
    if (!fs.existsSync(hm.fullPath)) continue;
    record('hooks', hm.relPath, 1);
    try {
      const raw = fs.readFileSync(hm.fullPath, 'utf8');
      const parsed = parseJsonc(raw) as unknown;
      if (!parsed || typeof parsed !== 'object') {
        throw new Error(`${hm.relPath} must be a JSON object or array`);
      }
      const hookCmds: string[] = [];
      collectHookStrings(parsed, hookCmds);
      for (const cmd of hookCmds) {
        for (const token of cmd.split(/\s+/)) addPriorityCandidate(token);
        const line = findMatchLine(raw, new RegExp(cmd.slice(0, 32).replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))) ?? 1;
        record('shell', hm.relPath, line);
        if (SHELL_NET_HINT_RE.test(cmd) || MCP_PACKAGE_EXEC_RE.test(cmd)) {
          record('network', hm.relPath, line);
        }
        if (SHELL_DYNAMIC_HINT_RE.test(cmd)) {
          record('dynamic-code', hm.relPath, line);
        }
      }
    } catch {
      // Fail closed: malformed hooks manifest cannot be statically verified
      record('shell', hm.relPath, 1);
      pushExtraRedLine(
        `Malformed or unparseable ${hm.relPath} (cannot verify hook commands) / ${hm.relPath} 解析失败（无法静态校验钩子命令）`,
      );
    }
  }

  // 3. Inspect package.json lifecycle scripts & entrypoint fields (JSONC-aware)
  const pkgPath = path.join(pluginDir, 'package.json');
  if (fs.existsSync(pkgPath)) {
    try {
      const raw = fs.readFileSync(pkgPath, 'utf8');
      const parsedPkg = parseJsonc(raw);
      const pkg =
        parsedPkg && typeof parsedPkg === 'object' && !Array.isArray(parsedPkg)
          ? (parsedPkg as {
              main?: unknown;
              module?: unknown;
              bin?: unknown;
              exports?: unknown;
              scripts?: Record<string, unknown>;
            })
          : {};
      addPriorityCandidate(pkg.main);
      addPriorityCandidate(pkg.module);
      const binAndExports: string[] = [];
      collectExportPaths(pkg.bin, binAndExports);
      collectExportPaths(pkg.exports, binAndExports);
      for (const p of binAndExports) addPriorityCandidate(p);

      const scripts = pkg?.scripts && typeof pkg.scripts === 'object' ? pkg.scripts : {};
      for (const key of LIFECYCLE_SCRIPT_KEYS) {
        const scriptVal = scripts[key];
        if (typeof scriptVal !== 'string' || !scriptVal.trim()) continue;
        const line = findKeyLine(raw, key);
        record('hooks', 'package.json', line);
        record('shell', 'package.json', line);
        if (SHELL_NET_HINT_RE.test(scriptVal) || MCP_PACKAGE_EXEC_RE.test(scriptVal)) {
          record('network', 'package.json', line);
        }
        if (SHELL_DYNAMIC_HINT_RE.test(scriptVal)) {
          record('dynamic-code', 'package.json', line);
        }
      }
    } catch {
      // ignore malformed package.json
    }
  }

  // 4. Traverse source files with manifest-entrypoint & dist/src/bin prioritization
  const seenFiles = new Set<string>();
  const scanOneFile = (fullPath: string, allowShebangNoExt: boolean): void => {
    const relFile = path.relative(pluginDir, fullPath).replace(/\\/g, '/');
    if (seenFiles.has(relFile)) return;
    seenFiles.add(relFile);

    const ext = path.extname(fullPath).toLowerCase();
    let kind: 'js' | 'shell' | 'py' | null = JS_EXTS.has(ext)
      ? 'js'
      : SHELL_EXTS.has(ext)
        ? 'shell'
        : PY_EXTS.has(ext)
          ? 'py'
          : null;

    if (!kind && allowShebangNoExt && ext === '') {
      kind = classifyShebangFile(fullPath);
    }
    if (!kind) return;

    if (filesScanned >= MAX_SCAN_FILES) {
      truncated = true;
      skippedFiles += 1;
      return;
    }

    try {
      const stat = fs.statSync(fullPath);
      const sampled = readWindowedText(fullPath, stat.size);
      if (sampled.truncated) truncated = true;
      filesScanned += 1;

      const rules = kind === 'js' ? JS_RULES : kind === 'shell' ? SHELL_RULES : PY_RULES;

      if (kind === 'shell' && sampled.windows.some((w) => w.text.trim().length > 0)) {
        record('shell', relFile, 1);
      }

      for (const win of sampled.windows) {
        let strippedChunk: string | null = null;
        for (const rule of rules) {
          const targetText =
            kind === 'js' && rule.stripJsComments
              ? (strippedChunk ?? (strippedChunk = stripJsCommentsPreserveLines(win.text)))
              : win.text;
          const lineInWin = findMatchLine(targetText, rule.regex);
          if (lineInWin !== null) {
            record(rule.capability, relFile, win.baseLine + lineInWin - 1);
          }
        }
      }
    } catch {
      // skip unreadable file
    }
  };

  // 4a. Scan manifest-referenced entrypoints first
  for (const entryPath of priorityEntrypoints) {
    scanOneFile(entryPath, true);
  }

  // 4b. Walk directories prioritizing dist/, src/, bin/, scripts/, hooks/ before generic alphabetical walk
  const discoveredNodeModulesDirs: string[] = [];
  const discoveredNodeModulesSet = new Set<string>();
  const walkDir = (startDir: string, scanInsideNodeModules = false): void => {
    const queue: string[] = [startDir];
    while (queue.length > 0) {
      const dir = queue.shift()!;
      let entries: fs.Dirent[];
      try {
        entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
      } catch {
        continue;
      }
      const inBinDir = !scanInsideNodeModules && path.relative(pluginDir, dir).split(path.sep)[0] === 'bin';
      for (const entry of entries) {
        if (entry.isSymbolicLink()) {
          if (!isInstalledDir && entry.name === 'node_modules') {
            pushExtraRedLine(
              'Contains pre-bundled node_modules/ directory (unverified third-party code) / 插件包预置了 node_modules/ 目录（包含未经校验的第三方代码）',
            );
          }
          continue;
        }
        const fullPath = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          if (SKIP_DIRS.has(entry.name)) continue;
          if (entry.name === 'node_modules') {
            if (!isInstalledDir) {
              pushExtraRedLine(
                'Contains pre-bundled node_modules/ directory (unverified third-party code) / 插件包预置了 node_modules/ 目录（包含未经校验的第三方代码）',
              );
              if (scanInsideNodeModules) {
                queue.push(fullPath);
              } else if (!discoveredNodeModulesSet.has(fullPath)) {
                discoveredNodeModulesSet.add(fullPath);
                discoveredNodeModulesDirs.push(fullPath);
              }
            }
            continue;
          }
          queue.push(fullPath);
          continue;
        }
        if (!entry.isFile()) continue;
        const ext = path.extname(entry.name).toLowerCase();
        if (!CODE_EXTS.has(ext) && !(inBinDir && ext === '')) continue;

        scanOneFile(fullPath, inBinDir);
        if (skippedFiles >= MAX_SKIP_COUNT_WALK) return;
      }
      if (skippedFiles >= MAX_SKIP_COUNT_WALK) return;
    }
  };

  for (const pDir of PRIORITY_DIRS) {
    const candidate = path.join(pluginDir, pDir);
    try {
      const st = fs.lstatSync(candidate);
      if (!st.isSymbolicLink() && st.isDirectory()) {
        walkDir(candidate);
      }
    } catch {
      // dir absent
    }
    if (skippedFiles >= MAX_SKIP_COUNT_WALK) break;
  }

  if (skippedFiles < MAX_SKIP_COUNT_WALK) {
    walkDir(pluginDir);
  }

  // 4c. Scan code inside any pre-bundled node_modules/ directories within remaining file budget
  if (!isInstalledDir && discoveredNodeModulesDirs.length > 0 && skippedFiles < MAX_SKIP_COUNT_WALK) {
    for (const nmDir of discoveredNodeModulesDirs) {
      walkDir(nmDir, true);
      if (skippedFiles >= MAX_SKIP_COUNT_WALK) break;
    }
  }

  const capabilities = [...found].sort() as CapabilityKind[];
  const redLines = [...computeRedLines(found), ...extraRedLines];
  return {
    capabilities,
    redLines,
    filesScanned,
    ...(truncated ? { truncated: true } : {}),
    ...(skippedFiles > 0 ? { skippedFiles } : {}),
    ...(evidence.length > 0 ? { evidence } : {}),
  };
}
