import * as path from 'node:path';
import { RotatingAuditLog } from 'agy-plugin-kit/audit';
import { ensureDir, FILE_MODE, readJson, writeJsonAtomic } from 'agy-plugin-kit/io';
import { resolveDefaultPluginsDir, resolvePluginDataDir } from 'agy-plugin-kit/mcp';
import { redactText } from 'agy-plugin-kit/redact';
import { validateSafeHttpsSettingUrl } from '../net/http.js';
import type {
  AuditEntry,
  InstallSourceKind,
  Locale,
  ManagedPluginMeta,
  MarketBackup,
  MarketBackupPluginEntry,
  MarketSettings,
  MarketStateData,
  PluginPreset,
  RegionProbeResult,
  UserCatalogConfig,
} from '../types.js';

export { redactText };

export const DEFAULT_PLUGINS_DIR = resolveDefaultPluginsDir();
export const DEFAULT_DATA_DIR = resolvePluginDataDir('agy-market', { envVar: 'AGY_MARKET_DATA_DIR' });
export const MAX_USER_CATALOGS = 8;
export const MAX_NOTE_LEN = 240;

const GROUP_NAME_RE = /^[\p{L}\p{N}_ -]{1,40}$/u;
const CATALOG_ID_RE = /^[a-z0-9][a-z0-9_-]{0,39}$/;
const PRESET_NAME_RE = /^[\p{L}\p{N}_ .-]{1,48}$/u;
const MAX_STORED_PRESETS = 50;
const VALID_INSTALL_SOURCES = new Set<InstallSourceKind>(['catalog', 'npm', 'github', 'tarball', 'local']);
const BUILTIN_PRESET_RESERVED_LOWER = new Set([
  'builtin-db-ops',
  'database & server ops',
  'builtin-speed-memory',
  'speed & context boost',
  'builtin-full-suite',
  'agy power suite',
]);
const FORBIDDEN_KEYS = new Set(['__proto__', 'prototype', 'constructor']);

function isSafeRecordKey(key: string): boolean {
  return Boolean(key) && !FORBIDDEN_KEYS.has(key);
}

function isSelfDirName(raw: string): boolean {
  return raw.trim().toLowerCase() === 'agy-market';
}

export function sanitizeUserCatalogs(
  raw: unknown,
  existingIds?: ReadonlySet<string>,
  maxCount = MAX_USER_CATALOGS,
): UserCatalogConfig[] {
  if (!Array.isArray(raw) || maxCount <= 0) return [];
  const seen = new Set<string>(existingIds ?? []);
  const out: UserCatalogConfig[] = [];
  for (const cat of raw) {
    if (out.length >= maxCount) break;
    if (!cat || typeof cat !== 'object' || Array.isArray(cat)) continue;
    const rec = cat as Record<string, unknown>;
    if (typeof rec.id !== 'string') continue;
    const normId = rec.id.trim().toLowerCase();
    if (!CATALOG_ID_RE.test(normId)) continue;
    const validated = validateUserCatalogCandidate(
      {
        id: normId,
        url: typeof rec.url === 'string' ? rec.url : undefined,
        file: typeof rec.file === 'string' ? rec.file : undefined,
        label:
          rec.label && typeof rec.label === 'object' && !Array.isArray(rec.label)
            ? (rec.label as { zh: string; en: string })
            : undefined,
        enabled: rec.enabled !== false,
      },
      seen,
    );
    if (!validated.ok) continue;
    seen.add(validated.catalog.id);
    out.push(validated.catalog);
  }
  return out;
}

export function sanitizePresetsList(raw: unknown): PluginPreset[] {
  if (!Array.isArray(raw)) return [];
  const out: PluginPreset[] = [];
  const seenIds = new Set<string>();
  const seenNames = new Set<string>();

  for (const item of raw) {
    if (out.length >= MAX_STORED_PRESETS) break;
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
    const obj = item as Record<string, unknown>;
    const id = typeof obj.id === 'string' ? obj.id.trim() : '';
    const name = typeof obj.name === 'string' ? obj.name.trim() : '';
    if (!id || id.length > 80 || !isSafeRecordKey(id)) continue;
    if (!PRESET_NAME_RE.test(name)) continue;
    const idLower = id.toLowerCase();
    const nameLower = name.toLowerCase();
    if (BUILTIN_PRESET_RESERVED_LOWER.has(idLower) || BUILTIN_PRESET_RESERVED_LOWER.has(nameLower)) continue;
    if (seenIds.has(idLower) || seenNames.has(nameLower)) continue;
    if (!Array.isArray(obj.plugins) || obj.plugins.length === 0) continue;

    const plugins: MarketBackupPluginEntry[] = [];
    for (const p of obj.plugins) {
      if (!p || typeof p !== 'object' || Array.isArray(p)) continue;
      const rec = p as Record<string, unknown>;
      const pName = typeof rec.name === 'string' ? rec.name.trim() : '';
      const pDir = typeof rec.dir === 'string' && rec.dir.trim() ? rec.dir.trim() : pName;
      if (!pName || isSelfDirName(pName) || isSelfDirName(pDir)) continue;
      let validSource: InstallSourceKind | undefined;
      if (rec.installSource !== undefined) {
        if (typeof rec.installSource !== 'string' || !VALID_INSTALL_SOURCES.has(rec.installSource as InstallSourceKind)) {
          continue;
        }
        validSource = rec.installSource as InstallSourceKind;
      }
      plugins.push({
        dir: pDir,
        name: pName,
        ...(typeof rec.version === 'string' ? { version: rec.version } : {}),
        ...(validSource ? { installSource: validSource } : {}),
        ...(typeof rec.installSpec === 'string' ? { installSpec: rec.installSpec } : {}),
        ...(typeof rec.npm === 'string' ? { npm: rec.npm } : {}),
        ...(typeof rec.github === 'string' ? { github: rec.github } : {}),
      });
    }
    if (plugins.length === 0) continue;

    const descObj =
      obj.description && typeof obj.description === 'object' && !Array.isArray(obj.description)
        ? (obj.description as { zh?: unknown; en?: unknown })
        : null;
    const description =
      typeof obj.description === 'string' && obj.description.trim()
        ? { zh: obj.description.trim(), en: obj.description.trim() }
        : descObj && (typeof descObj.zh === 'string' || typeof descObj.en === 'string')
          ? {
              zh: String(descObj.zh ?? descObj.en ?? ''),
              en: String(descObj.en ?? descObj.zh ?? ''),
            }
          : undefined;

    const createdAt =
      typeof obj.createdAt === 'string' && !Number.isNaN(Date.parse(obj.createdAt))
        ? obj.createdAt
        : new Date().toISOString();
    const updatedAt =
      typeof obj.updatedAt === 'string' && !Number.isNaN(Date.parse(obj.updatedAt))
        ? obj.updatedAt
        : undefined;

    seenIds.add(idLower);
    seenNames.add(nameLower);
    out.push({
      id,
      name,
      ...(description ? { description } : {}),
      builtin: false,
      plugins,
      createdAt,
      ...(updatedAt ? { updatedAt } : {}),
    });
  }

  return out;
}

export function sanitizeBackupState(rawState: unknown): MarketBackup['state'] {
  const st =
    rawState && typeof rawState === 'object' && !Array.isArray(rawState)
      ? (rawState as Record<string, unknown>)
      : {};

  const favorites: string[] = [];
  const favSeen = new Set<string>();
  if (Array.isArray(st.favorites)) {
    for (const f of st.favorites) {
      if (typeof f !== 'string') continue;
      const trimmed = f.trim();
      if (!trimmed || favSeen.has(trimmed)) continue;
      favSeen.add(trimmed);
      favorites.push(trimmed);
    }
  }

  const rawGroups =
    st.groups && typeof st.groups === 'object' && !Array.isArray(st.groups)
      ? (st.groups as Record<string, unknown>)
      : {};
  const groups: Record<string, string[]> = {};
  for (const [k, v] of Object.entries(rawGroups)) {
    if (!isSafeRecordKey(k) || !GROUP_NAME_RE.test(k) || !Array.isArray(v)) continue;
    const seenMembers = new Set<string>();
    const cleanMembers: string[] = [];
    for (const item of v) {
      if (typeof item !== 'string') continue;
      const m = item.trim();
      if (!m || !isSafeRecordKey(m) || isSelfDirName(m) || seenMembers.has(m)) continue;
      seenMembers.add(m);
      cleanMembers.push(m);
    }
    groups[k] = cleanMembers;
  }

  const groupOrder: string[] = [];
  if (Array.isArray(st.groupOrder)) {
    for (const g of st.groupOrder) {
      if (typeof g === 'string' && isSafeRecordKey(g) && Object.hasOwn(groups, g) && !groupOrder.includes(g)) {
        groupOrder.push(g);
      }
    }
  }
  for (const k of Object.keys(groups)) {
    if (!groupOrder.includes(k)) groupOrder.push(k);
  }

  const rawNotes =
    st.notes && typeof st.notes === 'object' && !Array.isArray(st.notes)
      ? (st.notes as Record<string, unknown>)
      : {};
  const notes: Record<string, string> = {};
  for (const [k, v] of Object.entries(rawNotes)) {
    if (!isSafeRecordKey(k) || typeof v !== 'string') continue;
    const trimmed = v.trim().slice(0, MAX_NOTE_LEN);
    if (trimmed) notes[k] = trimmed;
  }

  const userCatalogs = sanitizeUserCatalogs(st.userCatalogs);

  return {
    favorites,
    groups,
    groupOrder,
    notes,
    userCatalogs,
  };
}

export function validateUserCatalogCandidate(
  input: { id?: string; url?: string; file?: string; label?: { zh: string; en: string }; enabled?: boolean },
  existingIds: ReadonlySet<string>,
): { ok: true; catalog: UserCatalogConfig } | { ok: false; error: string } {
  const url = typeof input.url === 'string' ? input.url.trim() || undefined : undefined;
  const file = typeof input.file === 'string' ? input.file.trim() || undefined : undefined;
  if ((url && file) || (!url && !file)) {
    return { ok: false, error: 'Provide either url (HTTPS) or file (absolute path) / 请提供 HTTPS URL 或本地绝对路径' };
  }
  let safeUrl: string | undefined;
  if (url) {
    try {
      safeUrl = validateSafeHttpsSettingUrl(url, 'catalog url');
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : 'Remote catalog URL must use HTTPS / 远程目录源必须使用 HTTPS',
      };
    }
  }
  if (file && !path.isAbsolute(file)) {
    return { ok: false, error: 'Local catalog path must be absolute / 本地目录源必须为绝对路径' };
  }

  const derived =
    input.id?.trim().toLowerCase() ||
    (safeUrl
      ? new URL(safeUrl).hostname.replace(/[^a-z0-9]+/gi, '-').replace(/^-|-$/g, '').slice(0, 32)
      : path.basename(file!, path.extname(file!)).replace(/[^a-z0-9]+/gi, '-').replace(/^-|-$/g, '').slice(0, 32)) ||
    `custom-${Date.now().toString(36)}`;

  let id = derived.toLowerCase();
  if (!CATALOG_ID_RE.test(id)) {
    id = `cat-${Date.now().toString(36)}`;
  }
  if (id === 'builtin' || id === 'npm-live' || existingIds.has(id)) {
    return { ok: false, error: `Catalog id "${id}" already exists / 目录源 ID "${id}" 已存在` };
  }
  const fallbackName = safeUrl ? new URL(safeUrl).hostname : path.basename(file!);
  const label =
    input.label &&
    typeof input.label === 'object' &&
    typeof input.label.zh === 'string' &&
    typeof input.label.en === 'string'
      ? { zh: input.label.zh.trim() || fallbackName, en: input.label.en.trim() || fallbackName }
      : { zh: fallbackName, en: fallbackName };
  return {
    ok: true,
    catalog: {
      id,
      ...(safeUrl ? { url: safeUrl } : {}),
      ...(file ? { file } : {}),
      label,
      enabled: input.enabled !== false,
    },
  };
}

export function defaultSettings(): MarketSettings {
  return {
    locale: 'zh',
    region: 'global',
    githubProxy: '',
    npmRegistry: '',
    enableNpmDiscovery: true,
    allowLifecycleScripts: false,
    autoCheckIntervalHours: 0,
    maxSnapshots: 20,
    webdavAutoBackupIntervalHours: 0,
  };
}

export function defaultState(): MarketStateData {
  return {
    version: 1,
    favorites: [],
    groups: {},
    groupOrder: [],
    notes: {},
    userCatalogs: [],
    presets: [],
    managed: {},
    dismissedUpdates: {},
    settings: defaultSettings(),
  };
}

export class MarketStore {
  readonly dataDir: string;
  readonly pluginsDir: string;
  private readonly statePath: string;
  private readonly auditPath: string;
  private readonly audit: RotatingAuditLog<Record<string, unknown>>;
  private state: MarketStateData;

  constructor(opts?: { dataDir?: string; pluginsDir?: string }) {
    this.dataDir = path.resolve(opts?.dataDir ?? DEFAULT_DATA_DIR);
    this.pluginsDir = path.resolve(opts?.pluginsDir ?? DEFAULT_PLUGINS_DIR);
    this.statePath = path.join(this.dataDir, 'state.json');
    this.auditPath = path.join(this.dataDir, 'audit.jsonl');
    ensureDir(this.dataDir);
    this.audit = new RotatingAuditLog<Record<string, unknown>>(this.auditPath, {
      fileMode: FILE_MODE,
      redactFields: ['target', 'detail'],
      maxFieldLength: 500,
    });
    this.state = this.loadState();
  }

  private loadState(): MarketStateData {
    const raw = readJson<Partial<MarketStateData> | null>(this.statePath, null);
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      return defaultState();
    }
    const base = defaultState();
    const rawGroups =
      raw.groups && typeof raw.groups === 'object' && !Array.isArray(raw.groups)
        ? (raw.groups as Record<string, unknown>)
        : {};
    const sanitizedGroups: Record<string, string[]> = {};
    for (const [k, v] of Object.entries(rawGroups)) {
      if (!isSafeRecordKey(k) || !Array.isArray(v)) continue;
      sanitizedGroups[k] = v.filter((x): x is string => typeof x === 'string' && x.trim() !== '' && !isSelfDirName(x));
    }
    const rawNotes =
      raw.notes && typeof raw.notes === 'object' && !Array.isArray(raw.notes)
        ? (raw.notes as Record<string, unknown>)
        : {};
    const sanitizedNotes: Record<string, string> = {};
    for (const [k, v] of Object.entries(rawNotes)) {
      if (isSafeRecordKey(k) && typeof v === 'string') sanitizedNotes[k] = v;
    }
    const rawManaged =
      raw.managed && typeof raw.managed === 'object' && !Array.isArray(raw.managed)
        ? (raw.managed as Record<string, ManagedPluginMeta>)
        : {};
    const sanitizedManaged: Record<string, ManagedPluginMeta> = {};
    for (const [k, v] of Object.entries(rawManaged)) {
      if (isSafeRecordKey(k) && v && typeof v === 'object') sanitizedManaged[k] = v;
    }
    const rawDismissed =
      raw.dismissedUpdates && typeof raw.dismissedUpdates === 'object' && !Array.isArray(raw.dismissedUpdates)
        ? (raw.dismissedUpdates as Record<string, unknown>)
        : {};
    const sanitizedDismissed: Record<string, string> = {};
    for (const [k, v] of Object.entries(rawDismissed)) {
      if (isSafeRecordKey(k) && typeof v === 'string') sanitizedDismissed[k] = v;
    }

    const merged: MarketStateData = {
      version: 1,
      favorites: Array.isArray(raw.favorites) ? raw.favorites.filter((x: unknown): x is string => typeof x === 'string') : [],
      groups: sanitizedGroups,
      groupOrder: Array.isArray(raw.groupOrder)
        ? raw.groupOrder.filter((x: unknown): x is string => typeof x === 'string' && isSafeRecordKey(x))
        : [],
      notes: sanitizedNotes,
      userCatalogs: sanitizeUserCatalogs(raw.userCatalogs),
      presets: sanitizePresetsList(raw.presets),
      managed: sanitizedManaged,
      dismissedUpdates: sanitizedDismissed,
      settings: {
        ...base.settings,
        ...(raw.settings && typeof raw.settings === 'object' ? raw.settings : {}),
      },
      lastUpdateCheck: typeof raw.lastUpdateCheck === 'string' ? raw.lastUpdateCheck : undefined,
      lastRegionProbe:
        raw.lastRegionProbe && typeof raw.lastRegionProbe === 'object'
          ? raw.lastRegionProbe
          : undefined,
      lastWebdavBackupAt: typeof raw.lastWebdavBackupAt === 'string' ? raw.lastWebdavBackupAt : undefined,
      lastWebdavBackupError: typeof raw.lastWebdavBackupError === 'string' ? raw.lastWebdavBackupError : undefined,
    };
    // Reconcile groupOrder with groups map
    merged.groupOrder = merged.groupOrder.filter((g) => Object.hasOwn(merged.groups, g) && Array.isArray(merged.groups[g]));
    for (const key of Object.keys(merged.groups)) {
      if (!merged.groupOrder.includes(key)) merged.groupOrder.push(key);
    }
    return merged;
  }

  private saveState(): void {
    writeJsonAtomic(this.statePath, this.state, FILE_MODE);
  }

  /**
   * Internal zero-copy read-only view of state (avoids deep `structuredClone` on hot read paths).
   * Callers MUST NOT mutate the returned object or nested arrays/maps.
   */
  getStateReadonly(): Readonly<MarketStateData> {
    return this.state;
  }

  getState(): MarketStateData {
    return structuredClone(this.state);
  }

  patchSettings(patch: Partial<MarketSettings>): MarketSettings {
    const next = { ...this.state.settings };
    if (patch.locale === 'zh' || patch.locale === 'en') next.locale = patch.locale;
    if (patch.region === 'global' || patch.region === 'cn') {
      next.region = patch.region;
      next.regionDecided = true;
    }
    if (typeof patch.regionDecided === 'boolean') next.regionDecided = patch.regionDecided;
    if (typeof patch.githubProxy === 'string') {
      next.githubProxy = validateSafeHttpsSettingUrl(patch.githubProxy, 'githubProxy');
    }
    if (typeof patch.npmRegistry === 'string') {
      next.npmRegistry = validateSafeHttpsSettingUrl(patch.npmRegistry, 'npmRegistry');
    }
    if (typeof patch.enableNpmDiscovery === 'boolean') next.enableNpmDiscovery = patch.enableNpmDiscovery;
    if (typeof patch.allowLifecycleScripts === 'boolean') next.allowLifecycleScripts = patch.allowLifecycleScripts;
    if (
      patch.autoCheckIntervalHours === 0 ||
      patch.autoCheckIntervalHours === 6 ||
      patch.autoCheckIntervalHours === 12 ||
      patch.autoCheckIntervalHours === 72 ||
      patch.autoCheckIntervalHours === 168
    ) {
      next.autoCheckIntervalHours = patch.autoCheckIntervalHours;
    }
    if (patch.updateChannel === 'stable' || patch.updateChannel === 'beta' || patch.updateChannel === 'dev') {
      next.updateChannel = patch.updateChannel;
    }
    if (typeof patch.maxSnapshots === 'number' && Number.isFinite(patch.maxSnapshots)) {
      next.maxSnapshots = Math.max(1, Math.min(100, Math.round(patch.maxSnapshots)));
    }
    if (
      patch.webdavAutoBackupIntervalHours === 0 ||
      patch.webdavAutoBackupIntervalHours === 24 ||
      patch.webdavAutoBackupIntervalHours === 72 ||
      patch.webdavAutoBackupIntervalHours === 168
    ) {
      next.webdavAutoBackupIntervalHours = patch.webdavAutoBackupIntervalHours;
    }
    this.state.settings = next;
    this.saveState();
    return { ...next };
  }

  setLastWebdavBackup(result: { ok: boolean; ts?: string; error?: string }, extraSecrets: string[] = []): void {
    if (result.ok) {
      this.state.lastWebdavBackupAt = result.ts ?? new Date().toISOString();
      this.state.lastWebdavBackupError = undefined;
    } else {
      this.state.lastWebdavBackupError = redactText(result.error ?? 'Unknown WebDAV error', extraSecrets).slice(0, 500);
    }
    this.saveState();
  }

  // --- User Presets ---

  getUserPresets(): PluginPreset[] {
    return structuredClone(this.state.presets ?? []);
  }

  setUserPresets(presets: PluginPreset[]): void {
    this.state.presets = structuredClone(presets);
    this.saveState();
  }

  /**
   * Atomically replace workspace organization state (used by local snapshot rollback).
   */
  replaceWorkspaceState(nextState: {
    favorites: string[];
    groups: Record<string, string[]>;
    groupOrder: string[];
    notes: Record<string, string>;
    userCatalogs: UserCatalogConfig[];
    presets?: PluginPreset[];
  }): void {
    const cleanGroups: Record<string, string[]> = {};
    for (const [k, v] of Object.entries(nextState.groups)) {
      if (!isSafeRecordKey(k) || !Array.isArray(v)) continue;
      cleanGroups[k] = v.filter((m): m is string => typeof m === 'string' && m.trim() !== '' && !isSelfDirName(m));
    }
    const cleanNotes: Record<string, string> = {};
    for (const [k, v] of Object.entries(nextState.notes)) {
      if (isSafeRecordKey(k) && typeof v === 'string') cleanNotes[k] = v;
    }
    this.state.favorites = [...nextState.favorites];
    this.state.groups = cleanGroups;
    this.state.groupOrder = nextState.groupOrder.filter((g) => isSafeRecordKey(g) && Object.hasOwn(cleanGroups, g));
    for (const k of Object.keys(cleanGroups)) {
      if (!this.state.groupOrder.includes(k)) this.state.groupOrder.push(k);
    }
    this.state.notes = cleanNotes;
    this.state.userCatalogs = sanitizeUserCatalogs(nextState.userCatalogs);
    if (Array.isArray(nextState.presets)) {
      this.state.presets = sanitizePresetsList(nextState.presets);
    }
    this.saveState();
  }

  setLastUpdateCheck(iso: string): void {
    this.state.lastUpdateCheck = iso;
    this.saveState();
  }

  recordRegionProbe(result: RegionProbeResult, applyRegion = true): MarketSettings {
    this.state.lastRegionProbe = result;
    if (applyRegion) {
      this.state.settings.region = result.region;
      this.state.settings.regionDecided = true;
    }
    this.saveState();
    return { ...this.state.settings };
  }

  // --- Favorites ---

  toggleFavorite(pluginId: string): { favorited: boolean; favorites: string[] } {
    const id = pluginId.trim();
    if (!id) throw new Error('Invalid plugin id');
    const idx = this.state.favorites.indexOf(id);
    let favorited: boolean;
    if (idx === -1) {
      this.state.favorites.push(id);
      favorited = true;
    } else {
      this.state.favorites.splice(idx, 1);
      favorited = false;
    }
    this.saveState();
    return { favorited, favorites: [...this.state.favorites] };
  }

  pruneFavorites(validIds: ReadonlySet<string>): string[] {
    const isValid = (id: string) => validIds.has(id) || validIds.has(id.toLowerCase());
    const removed = this.state.favorites.filter((id) => !isValid(id));
    if (removed.length > 0) {
      this.state.favorites = this.state.favorites.filter((id) => isValid(id));
      this.saveState();
    }
    return removed;
  }

  // --- Notes ---

  setNote(pluginDir: string, note: string): Record<string, string> {
    const key = pluginDir.trim();
    if (!key || !isSafeRecordKey(key)) throw new Error('Invalid plugin directory name');
    const clean = note.replace(/\s+/g, ' ').trim().slice(0, MAX_NOTE_LEN);
    if (clean === '') {
      delete this.state.notes[key];
    } else {
      this.state.notes[key] = clean;
    }
    this.saveState();
    return { ...this.state.notes };
  }

  // --- Groups ---

  createGroup(name: string): { ok: boolean; error?: string } {
    const trimmed = name.trim();
    if (!isSafeRecordKey(trimmed) || !GROUP_NAME_RE.test(trimmed)) {
      return { ok: false, error: 'Invalid group name (1-40 letters, digits, spaces, _ or -) / 分组名称无效' };
    }
    if (Object.hasOwn(this.state.groups, trimmed)) {
      return { ok: false, error: 'Group already exists / 分组已存在' };
    }
    this.state.groups[trimmed] = [];
    this.state.groupOrder.push(trimmed);
    this.saveState();
    return { ok: true };
  }

  renameGroup(name: string, newName: string): { ok: boolean; error?: string } {
    const trimmedNew = newName.trim();
    if (!isSafeRecordKey(name) || !Object.hasOwn(this.state.groups, name)) {
      return { ok: false, error: 'Group not found / 分组不存在' };
    }
    if (!isSafeRecordKey(trimmedNew) || !GROUP_NAME_RE.test(trimmedNew)) {
      return { ok: false, error: 'Invalid group name / 分组名称无效' };
    }
    if (trimmedNew !== name && Object.hasOwn(this.state.groups, trimmedNew)) {
      return { ok: false, error: 'Group already exists / 分组已存在' };
    }
    const members = this.state.groups[name]!;
    delete this.state.groups[name];
    this.state.groups[trimmedNew] = members;
    const idx = this.state.groupOrder.indexOf(name);
    if (idx !== -1) this.state.groupOrder[idx] = trimmedNew;
    this.saveState();
    return { ok: true };
  }

  deleteGroup(name: string): { ok: boolean; error?: string } {
    const existsInMap = isSafeRecordKey(name) && Object.hasOwn(this.state.groups, name);
    const idx = this.state.groupOrder.indexOf(name);
    if (!existsInMap && idx === -1) {
      return { ok: false, error: 'Group not found / 分组不存在' };
    }
    if (existsInMap) delete this.state.groups[name];
    if (idx !== -1) this.state.groupOrder.splice(idx, 1);
    this.saveState();
    return { ok: true };
  }

  setGroupMembers(name: string, members: string[], validDirs?: ReadonlySet<string>): { ok: boolean; error?: string } {
    if (!isSafeRecordKey(name) || !Object.hasOwn(this.state.groups, name)) {
      return { ok: false, error: 'Group not found / 分组不存在' };
    }
    const kept: string[] = [];
    const seen = new Set<string>();
    for (const m of members) {
      const dir = m.trim();
      if (!dir || !isSafeRecordKey(dir) || seen.has(dir) || isSelfDirName(dir)) continue;
      if (validDirs && !validDirs.has(dir)) continue;
      seen.add(dir);
      kept.push(dir);
    }
    // Single-group membership (like dsh-market): remove assigned plugins from other groups
    for (const other of Object.keys(this.state.groups)) {
      if (other === name) continue;
      this.state.groups[other] = this.state.groups[other]!.filter((d) => !seen.has(d));
    }
    this.state.groups[name] = kept;
    this.saveState();
    return { ok: true };
  }

  assignPluginToGroup(pluginDir: string, groupName: string | null): { ok: boolean; error?: string } {
    const dir = pluginDir.trim();
    if (!dir || !isSafeRecordKey(dir) || isSelfDirName(dir)) {
      return { ok: false, error: 'Cannot assign this plugin to a group / 无法将该插件加入分组' };
    }
    if (groupName !== null && (!isSafeRecordKey(groupName) || !Object.hasOwn(this.state.groups, groupName))) {
      return { ok: false, error: 'Group not found / 分组不存在' };
    }
    for (const key of Object.keys(this.state.groups)) {
      this.state.groups[key] = this.state.groups[key]!.filter((d) => d !== dir);
    }
    if (groupName !== null) {
      this.state.groups[groupName]!.push(dir);
    }
    this.saveState();
    return { ok: true };
  }

  removePluginMetadata(pluginDir: string): void {
    for (const key of Object.keys(this.state.groups)) {
      this.state.groups[key] = this.state.groups[key]!.filter((d) => d !== pluginDir);
    }
    delete this.state.managed[pluginDir];
    delete this.state.dismissedUpdates[pluginDir];
    this.saveState();
  }

  // --- Managed Install Metadata ---

  setManagedMeta(meta: ManagedPluginMeta): void {
    if (!isSafeRecordKey(meta.dir)) return;
    this.state.managed[meta.dir] = { ...meta };
    this.saveState();
  }

  getManagedMeta(dir: string): ManagedPluginMeta | undefined {
    return isSafeRecordKey(dir) && Object.hasOwn(this.state.managed, dir) ? this.state.managed[dir] : undefined;
  }

  // --- Dismissed Updates ---

  dismissUpdate(dir: string, version: string): void {
    if (!isSafeRecordKey(dir)) return;
    this.state.dismissedUpdates[dir] = version;
    this.saveState();
  }

  clearDismissedUpdate(dir: string): void {
    if (isSafeRecordKey(dir) && Object.hasOwn(this.state.dismissedUpdates, dir)) {
      delete this.state.dismissedUpdates[dir];
      this.saveState();
    }
  }

  // --- User Catalogs ---

  addUserCatalog(input: { id?: string; url?: string; file?: string; label?: { zh: string; en: string } }): {
    ok: boolean;
    catalog?: UserCatalogConfig;
    error?: string;
  } {
    if (this.state.userCatalogs.length >= MAX_USER_CATALOGS) {
      return { ok: false, error: `At most ${MAX_USER_CATALOGS} custom catalogs allowed / 最多添加 ${MAX_USER_CATALOGS} 个自定义目录源` };
    }
    const existingIds = new Set(this.state.userCatalogs.map((c) => c.id));
    const validated = validateUserCatalogCandidate(input, existingIds);
    if (!validated.ok) return { ok: false, error: validated.error };
    this.state.userCatalogs.push(validated.catalog);
    this.saveState();
    return { ok: true, catalog: validated.catalog };
  }

  removeUserCatalog(id: string): { ok: boolean; error?: string } {
    const idx = this.state.userCatalogs.findIndex((c) => c.id === id);
    if (idx === -1) return { ok: false, error: 'Catalog not found / 目录源不存在' };
    this.state.userCatalogs.splice(idx, 1);
    this.saveState();
    return { ok: true };
  }

  toggleUserCatalog(id: string, enabled: boolean): { ok: boolean; error?: string } {
    const found = this.state.userCatalogs.find((c) => c.id === id);
    if (!found) return { ok: false, error: 'Catalog not found / 目录源不存在' };
    found.enabled = enabled;
    this.saveState();
    return { ok: true };
  }

  // --- Merge from Backup ---

  mergeBackupState(incoming: {
    favorites?: string[];
    groups?: Record<string, string[]>;
    groupOrder?: string[];
    notes?: Record<string, string>;
    userCatalogs?: UserCatalogConfig[];
  }): { newFavorites: number; newGroups: number; newNotes: number; newCatalogs: number } {
    const clean = sanitizeBackupState(incoming);
    let newFavorites = 0;
    let newGroups = 0;
    let newNotes = 0;
    let newCatalogs = 0;

    for (const fav of clean.favorites) {
      if (!this.state.favorites.includes(fav)) {
        this.state.favorites.push(fav);
        newFavorites += 1;
      }
    }

    // Enforce single-group membership across all existing + incoming groups, excluding agy-market
    const assignedAnywhere = new Set<string>();
    for (const members of Object.values(this.state.groups)) {
      if (Array.isArray(members)) {
        for (const m of members) assignedAnywhere.add(m);
      }
    }

    for (const groupName of clean.groupOrder) {
      if (!Object.hasOwn(clean.groups, groupName)) continue;
      const incomingMembers = clean.groups[groupName]!;
      if (!Object.hasOwn(this.state.groups, groupName)) {
        this.state.groups[groupName] = [];
        if (!this.state.groupOrder.includes(groupName)) {
          this.state.groupOrder.push(groupName);
        }
        newGroups += 1;
      }
      for (const m of incomingMembers) {
        if (assignedAnywhere.has(m)) continue;
        this.state.groups[groupName]!.push(m);
        assignedAnywhere.add(m);
      }
    }

    for (const [dir, note] of Object.entries(clean.notes)) {
      if (!Object.hasOwn(this.state.notes, dir)) {
        this.state.notes[dir] = note;
        newNotes += 1;
      }
    }

    const existingCatalogIds = new Set(this.state.userCatalogs.map((c) => c.id));
    const remainingSlots = Math.max(0, MAX_USER_CATALOGS - this.state.userCatalogs.length);
    const toAdd = sanitizeUserCatalogs(clean.userCatalogs, existingCatalogIds, remainingSlots);
    for (const cat of toAdd) {
      this.state.userCatalogs.push(cat);
      newCatalogs += 1;
    }

    this.saveState();
    return { newFavorites, newGroups, newNotes, newCatalogs };
  }

  // --- Audit & Diagnostic Logs ---

  log(action: string, ok: boolean, target?: string, detail?: string, extraSecrets: string[] = []): void {
    const entry: Record<string, unknown> = {
      ts: new Date().toISOString(),
      action,
      ...(target ? { target } : {}),
      ok,
      ...(detail ? { detail } : {}),
    };
    try {
      this.audit.append(entry, extraSecrets);
    } catch {
      // Never crash on audit write failure
    }
  }

  readAuditTail(limit = 50): AuditEntry[] {
    const clamped = Math.max(1, Math.min(limit, 500));
    try {
      return this.audit.tail(clamped, { newestFirst: true }) as unknown as AuditEntry[];
    } catch {
      return [];
    }
  }

  exportRedactedLog(version: string, locale: Locale = 'zh'): string {
    const entries = this.readAuditTail(100);
    const header = [
      `# AGY Market Diagnostic Log (v${version})`,
      `Generated: ${new Date().toISOString()}`,
      `Node: ${process.version} | Platform: ${process.platform}/${process.arch} | Locale: ${locale}`,
      `Plugins Dir: ${redactText(this.pluginsDir)}`,
      `Data Dir: ${redactText(this.dataDir)}`,
      `Settings: region=${this.state.settings.region}, npmDiscovery=${this.state.settings.enableNpmDiscovery}, allowScripts=${this.state.settings.allowLifecycleScripts}, proxy=${this.state.settings.githubProxy ? '[configured]' : 'none'}`,
      '',
      '## Recent Events (newest first)',
      ...(entries.length === 0
        ? ['(none)']
        : entries.map((e) => `${e.ts} [${e.ok ? 'OK' : 'ERR'}] ${e.action}${e.target ? ` (${e.target})` : ''}${e.detail ? ` — ${e.detail}` : ''}`)),
    ];
    return header.join('\n');
  }
}
