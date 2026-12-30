# Changelog

All notable changes to **AGY Market (`agy-market`)** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and uses [Conventional Commits](https://www.conventionalcommits.org/) for automatic release note generation (see [.github/CHANGELOG_TEMPLATE.md](.github/CHANGELOG_TEMPLATE.md)).

## [Unreleased]

## [v1.2.5] - 2026-12-30

### Bug Fixes / 问题修复
- **installer**: use two distinct empty npmrc files (`.empty-user-npmrc` and `.empty-global-npmrc`) for `NPM_CONFIG_USERCONFIG` and `NPM_CONFIG_GLOBALCONFIG` during isolated runtime `npm install`, preventing `@npmcli/config` from crashing with `double-loading config ... as "global", previously loaded as "user"`.

**Full Changelog**: https://github.com/Yawanaika/agy-market/compare/v1.2.4...v1.2.5

## [v1.2.4] - 2026-12-30

### Security / 安全加固
- **scanner**: scan and flag pre-bundled `node_modules/` instead of silently skipping them; parse `mcp_config.json`, `hooks.json`, `hooks/hooks.json`, and `package.json` with `parseJsonc` and fail closed on malformed manifests; fix 256 KiB comment-stripper window-boundary desync and mark `isTruncatedHighRiskScan` fail-closed whenever files or >4 MiB byte ranges are skipped; expand JS/MCP/shell detection (`process.getBuiltinModule`, `worker_threads` `{ eval: true }`, `Module._compile`/`createRequire`, `constructor.constructor`, dot-prefixed `execSync`, bulk `process.env` serialization, `npx`/`npm exec`/`pnpm dlx`/`yarn dlx`, `node -p`/`--eval`/`--import=data:`).
- **installer,supply-chain**: isolate/stash bundled `.npmrc` and userconfig during `npm install` and validate `dependencies`/`optionalDependencies`/`overrides` against `file:`/`link:`/`git+`/unsafe URL specifiers; force `LC_ALL=C` / `LANG=C` for `tar` so non-English locales cannot disable pre-extraction size checks and reject truncated `tar` listing stdout (>10 MiB); block `.` / `..` / empty segments in GitHub `#ref`; preserve `backupPath` and roll back cleanly on post-swap `restorePreservedFilesFromBackup` collisions; replace glob regex compilation in `matchesPreservePattern` with a linear-time matcher (eliminating ReDoS); compute deterministic content digests for local directory TOCTOU confirmation.
- **confirmations,redaction,ssrf**: prevent UI/custom-catalog red-line confirmation suppression when `requireConfirm` is `false`; bind `allowLifecycleScripts` in `updatePlugin` and pin confirmed `latestVersion` in `updateAll`; enforce early case-insensitive self-protection for `agy-market`; redact WebDAV secrets on fetch/JSON exceptions and in `setLastWebdavBackup`; block IPv6 6to4 (`2002::/16`) and Teredo (`2001::/32`) in `isPrivateIp`, cancel non-OK response streams on retry, and enforce `https://` on npm/inventory external URLs.

### Bug Fixes, Performance & Shared Core / 问题修复、性能优化与底座升级
- **kit,catalog**: upgrade `agy-plugin-kit` to `^1.2.5` and sync built-in catalog versions (`agy-dbtool` `1.2.3`, `agy-sshtool` `1.2.3`, `agy-market` `1.2.4`).
- **perf**: parallelize custom `userCatalogs` fetches, avoid AES-GCM decryption in `readWebdavSecretMeta()`, reduce `structuredClone` overhead on internal readonly store lookups, bound `runtimeCache` with 128-entry LRU, and memoize local README/changelog snapshot JSON reads by `mtimeMs`.
- **store,ui,docs**: validate `userCatalogs` and sanitize `presets` in snapshots and `loadState`, unify `previewRestore` vs `mergeBackupState` sanitization, allow `preserve`/`userFiles` in `plugin.json` diagnostics, guard malformed `mcpServers` arrays, fix `BackupPanel` WebDAV state sync / header clearing / auto-backup reset, return structured errors on failed `manage_groups`, route `app_organize(add_catalog)` through `service.addUserCatalog`, and sync `rules/AGENTS.md`, `skills/agy-market/SKILL.md`, and `SECURITY.md`.
- **tests**: add `tests/v123-audit-fixes.spec.ts` (92 tests total).

**Full Changelog**: https://github.com/Yawanaika/agy-market/compare/v1.2.3...v1.2.4

## [v1.2.3] - 2026-12-29

### Bug Fixes & Shared Core / 问题修复与底座升级
- **changelog**: validate `updates-snapshot.json` freshness against both `currentVersion`/`latestVersion` and snapshot age (`generatedAt`, 36h TTL) before short-circuiting so stale bundled snapshots automatically refresh from live GitHub Releases while preserving offline (`skipNetwork`) and network-failure fallback.
- **kit,catalog**: upgrade `agy-plugin-kit` to `^1.2.3` and sync built-in catalog versions (`agy-dbtool` `1.2.2`, `agy-sshtool` `1.2.2`, `agy-market` `1.2.3`).

**Full Changelog**: https://github.com/Yawanaika/agy-market/compare/v1.2.2...v1.2.3

## [v1.2.2] - 2026-12-29

### Catalog Architecture & Live Sync / 独立目录仓库与实时同步
- **catalog**: decouple daily synced plugin listings into the standalone [`Yawanaika/agy-market-catalog`](https://github.com/Yawanaika/agy-market-catalog) repository with multi-mirror failover (GitHub Raw, GitHub Pages, jsDelivr CDN, and legacy storefront Pages) and automatic stale-mirror (>36h) skipping.
- **cache,ui**: eliminate stale bundled snapshot pollution when live remote catalog succeeds; persist successful remote syncs to `<dataDir>/catalog-cache.json` (automatically preferring whichever of cached vs. bundled snapshot is newer on offline startup); trigger automatic background live catalog sync when opening the console via `open_market_console`; display `generatedAt` timestamps in Settings.
- **ci**: update `sync-and-deploy.yml`, `catalog-health.yml`, and `release.yml` to consume `Yawanaika/agy-market-catalog` via `scripts/fetch-catalog.mjs` without committing daily 2 MB JSON diffs to `main`, while keeping `https://yawanaika.github.io/agy-market/plugins.json` continuously updated for legacy `<= v1.2.1` installs.

### Bug Fixes (Windows Update & Mirror Resilience) / 问题修复（#1）
- **installer,windows**: add async retry/backoff on whole-directory `renameSync` (`EBUSY`/`EPERM`/`EACCES`) and automatic fallback to SHA-256 verified in-place per-file sync (`src/plugins/swap.ts`) with external backups, unchanged-file skipping, and full automatic rollback on mid-sync errors (fixes #1).
- **installer,preserve**: preserve user/local files across both whole-directory swaps and in-place updates — built-in user conventions (`memory/MEMORY*.md`, `*.local.*`, `.env`, `user-data/**`, `local-data/**`), plugin-declared `preserve`/`userFiles`, user `.agymarketpreserve` overrides, and post-install non-package files detected via installed file manifests (`<dataDir>/manifests/<dir>.json`) (fixes #1).
- **npm,mirror**: automatically fall back from regional mirror (`registry.npmmirror.com`) to `https://registry.npmjs.org` on `ETARGET`/HTTP 404 across tarball resolution, download, runtime dependency install, `checkPluginUpdates`, and `checkSelfUpdate` while respecting custom `settings.npmRegistry`; prefer Node's bundled `npm-cli.js` (`shell: false`) and strip `devDependencies` (with lockfile stashing & full restoration) during runtime `npm install` to prevent `@npmcli/arborist` `edgesOut` crashes (fixes #1).

**Full Changelog**: https://github.com/Yawanaika/agy-market/compare/v1.2.1...v1.2.2

## [v1.2.1] - 2026-12-28

### Security / 安全加固
- **registry,ssrf,github**: strictly validate `settings.npmRegistry` and `githubProxy` (blocking Windows `npm.cmd` shell injection and unvalidated SSRF across all npm/update/changelog/self-update callers); normalize trailing DNS dots and reject embedded userinfo in `assertSafeRemoteHttpsUrl`; enforce `isValidGithubSlug` across catalog/changelog/readme/update paths to prevent `GITHUB_TOKEN` exposure to traversal endpoints; redact top-level MCP server errors.
- **red-lines,integrity,supply-chain**: enforce post-extraction static red-line confirmation on `updatePlugin` and UI `app_manage` with SHA-256 tarball digest binding (closing TOCTOU); verify npm `dist.integrity` (SRI SHA-512/384/256) before extraction; block installing/updating running `agy-market` itself; require `NEEDS_CONFIRMATION` for `catalogs:add` and cap local catalog files at 10 MiB; harden `extractTarballSafely` and reject symlinks in local copy mode.
- **scanner**: replace regex comment stripping with a string/template-aware JS lexer, prioritize manifest entrypoints, scan large files in overlapping windows with exact line numbers, and expand detection (`npx -y`/`uvx`/`bunx`, `hooks/hooks.json`, indirect `eval`, `vm`, `http2`, extensionless shebang scripts).

### Bug Fixes & Shared Core / 问题修复与底座升级
- **presets,npm,installer**: implement real installation inside `market_manage(presets:apply)` and add `market_manage(update_all)`; fix scoped `@scope/pkg` lookups via abbreviated packuments; lock `uninstallPlugin` with `withFileLock`, make `linkLocal` atomic with rollback, add random nonces to staging/backup dirs, strip stale `#tag` on GitHub updates, and default fallback ref to `HEAD`.
- **store,diagnostics,compat,ui**: guard group/store keys with `Object.hasOwn` and fix `mergeBackupState` empty `groupOrder` group loss; distinguish `os-mismatch`/`cpu-mismatch` diagnostics; fix `^0`/`^0.0` SemVer and Windows `PATH` parsing; fix `prune_favorites`, `SettingsPanel` sync, `DiagnosticsPanel` keys, and add interactive security confirmation modal in UI; upgrade to `agy-plugin-kit@^1.2.2`, reuse `writeJsonAtomic` in `snapshot.ts` and `checkVersionAlignment` in `bump-version.mjs`, and add directory-mtime caching to `inventory.ts`.
- **ci,catalog**: align `ci.yml` to `npm ci --ignore-scripts`, add `timeout-minutes` to `release.yml`, and sync built-in `agy-dbtool`, `agy-sshtool`, and `agy-market` catalog versions to `1.2.1`.

**Full Changelog**: https://github.com/Yawanaika/agy-market/compare/v1.2.0...v1.2.1

## [v1.2.0] - 2026-12-27

### Shared Core & Hardening / 共享底座与稳定性加固
- **kit**: upgrade to `agy-plugin-kit@1.2.0` — migrate `ConfirmationGuard` to `ChallengeStore.consumeWithMeta()` (eliminating the parallel `metaById` expiry leak), reuse `encryptFieldMap`/`decryptFieldMap` for WebDAV headers, and standardize data/plugins dir resolution via `resolvePluginDataDir`/`resolveDefaultPluginsDir`.
- **sync,ci**: keep `AbortController` active through `res.json()`/`res.text()` body reads in `scripts/sync-github-plugins.mjs`; add explicit `timeout-minutes` across `ci.yml`, `sync-and-deploy.yml`, and `catalog-health.yml` to prevent multi-hour hung runners.
- **deps,catalog**: align `vitest` (`^5.1.2`) and `vite` (`^6.4.1`) across the AGY suite, and sync built-in `agy-dbtool`, `agy-sshtool`, and `agy-market` manifest versions to `1.2.0`.

**Full Changelog**: https://github.com/Yawanaika/agy-market/compare/v1.1.1...v1.2.0

## [v1.1.1] - 2026-12-26

### Bug Fixes & Cross-Platform Hardening / 问题修复与跨平台加固
- **backup**: skip DNS SSRF lookup on the hardcoded `https://api.github.com/gists` endpoint (preventing false blocks under Clash/Surge Fake-IP `198.18.0.0/15` and corporate/Azure proxy DNS), while keeping strict `assertSafeRemoteHttpsUrl` + `ssrfSafe` validation on untrusted `file.raw_url` payloads.
- **ci,windows**: strip script shebangs in `vitest.config.ts`, enforce LF line endings via `.gitattributes`, raise Vitest `testTimeout` to `60s` for Windows NTFS storefront generation, gracefully handle unprivileged file-symlink environments in tests, and switch macOS runner to `macos-15`.
- **catalog**: sync built-in `agy-dbtool`, `agy-sshtool`, and `agy-market` manifest versions to `1.1.1`.

**Full Changelog**: https://github.com/Yawanaika/agy-market/compare/v1.1.0...v1.1.1

## [v1.1.0] - 2026-12-26

### Shared Core & Architecture / 共享底座与架构升级
- **kit**: migrate CLI (`bin/cli.mjs`), WebDAV credential vault (`FileSecretVault` AES-256-GCM with transparent legacy plaintext migration), store (`writeJsonAtomic`, `readJson`, `RotatingAuditLog`, `redactText`), confirmation guard (`ChallengeStore` with `timingSafeEqual` and bounded capacity), MCP server helpers (`createAppHtmlReader`, `setupGracefulShutdown`), and MCP App bridge (`AgyAppBridge`) onto `agy-plugin-kit`.
- **cli**: bundle `scripts/`, `site/`, `CHANGELOG.md`, and `package-lock.json` on `agy-market install` so `agy-market web` / `sync` work from installed copies; fix Windows Node 22 `npm.cmd` `EINVAL` and atomic staging swap.
- **mcp**: split monolithic 22-action `market_manager` into read-only `market_query` and write `market_manage` tools with `zod` argument validation, base64 icon stripping, compact JSON + `truncateUtf8` context budgeting, `hideFloatingComposer: true` on `aux_pane`, and Giscus CSP (`resourceDomains` + `frameDomains`).
- **license**: switch license to MITNC-1.1 (`SEE LICENSE IN LICENSE`).

### Security Fixes / 安全加固
- **installer,inventory,diagnostics (P0)**: eliminate Tarball Symlink -> Local Logo LFI chain — switch `extractTarballSafely` to async `spawn`, reject symlinks/hardlinks/devices/FIFOs via `tar -tvzf`, block Windows `..\` & drive prefixes, enforce file-count (4000) & extracted-size (100 MiB) anti-tar-bomb limits, verify `lstatSync` + `realpathSync` post-extraction, and enforce strict `lstatSync` + `realpathSync` + traversal guards in `readLocalLogoDataUri`, `hasLogo`, and diagnostics.
- **ssrf (P1)**: harden `assertSafeRemoteHttpsUrl` & `isPrivateIp` for bracketed IPv6 (`[::1]`), `fe80::/10` (`fe90`–`febf`), `64:ff9b::/96`, `ff00::/8`, and reserved IPv4 CIDRs (`192.0.0.0/24`, `198.18.0.0/15`, `224.0.0.0/4`, `240.0.0.0/4`); switch `fetchWithTimeout` to manual redirect following (max 5 hops) with per-hop SSRF validation and cross-origin auth header stripping; apply SSRF & streaming byte caps to custom catalogs, npm/remote tarballs, WebDAV, and truncated GitHub Gists (`raw_url`).
- **supply-chain (P1)**: bind `restoreBackup` and `prepareApplyPreset` challenges to canonical SHA-256 digests; add post-extraction secondary confirmation when static scanning discovers undisclosed capability red-lines; prevent dependency confusion by blocking public npm matching for `private: true` and `local`/`github`/`tarball` installs; preserve GitHub tags/refs & `catalogId` on updates and encode branch segments with `/`; lock target plugin directories with `withFileLock`, handle broken symlinks via `lstatSync`, reject invalid `sourceKind`, and restrict orphan cleanup to directories older than 10 minutes.
- **scanner (P1)**: parse `hooks.json`, `mcp_config.json`, and `package.json` lifecycle scripts; expand static scanner to `.bash`/`.zsh`/`.ps1`/`.bat`/`.cmd`/`.py` and additional JS APIs; head+tail sample >256 KB files with `truncated`/`skippedFiles`/`evidence` reporting; tighten `credentials` rules to reduce false positives.

### Bug Fixes & Frontend UX / 问题修复与前端体验
- **markdown (P0)**: fix 100% infinite loop in `SafeMarkdown` and `renderSafeMarkdownHtml` on non-heading `#` lines (`#hashtag`, `#42`, `#######`, `#`) with strict `/^#{1,6}\s+\S/` alignment and forward-progress fallback; enforce `https?://` on generated `<a href>` links in `build-site.mjs`.
- **catalog (P0)**: tag cache entries with `offlineOnly` so `skipNetwork: true` snapshots never poison subsequent live fetches, deduplicate concurrent `inFlight` requests, and invalidate cache on `restoreBackup`, `rollbackSnapshot`, and `githubProxy` settings changes.
- **search,jsonc,semver**: remove destructive single-char CJK stopwords (`能`/`找`/`搜`/`个`) so compound queries like `性能` stay intact; add Latin prefix matching & precompiled regexes; protect string literals in JSONC trailing-comma cleanup; unify SemVer 2.0.0 numeric prerelease comparison (`alpha.10 > alpha.2`) and support spaced/wildcard `.x` ranges in `compatibility.ts`; cap update check concurrency at 6 with `GITHUB_TOKEN`/`GH_TOKEN` support; add LRU limits to README/changelog caches and TTL to runtime binary cache.
- **ui**: add 48-card incremental pagination & 200ms search debounce to `DiscoverPanel`, react to secondary `open_market_console` queries/categories, reset `allowScripts` on plugin switch; show explicit `installSource`/`installSpec` in backup/preset/rollback diffs; guard clipboard writes in `BackupPanel` & `DiagnosticsPanel`; eliminate double startup RPC, locale closure overwrites, and queue ref races in `AppRoot`; reset `GithubRoutedImg` retry state on prop changes.

**Full Changelog**: https://github.com/Yawanaika/agy-market/compare/v1.0.3...v1.1.0


## [v1.0.3] - 2026-12-12

### Security & Quality / 安全与质量改进
- **mcp**: declare all four MCP tool annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) on all 8 tools and inline `market_manager` description.
- **deps**: upgrade `zod` to `^4.6.7` to resolve `GHSA-mrhx-c7xc-m3w5` (`npm audit`: 0 vulnerabilities).
- **tests**: add end-to-end MCP contract & invocation tests covering all 8 exposed tools (100% tool coverage).

**Full Changelog**: https://github.com/Yawanaika/agy-market/compare/v1.0.2...v1.0.3


## [v1.0.2] - 2026-12-10

### Bug Fixes / 问题修复
- **mcp,ui**: declare MCP App CSP resourceDomains for plugin logos/screenshots and paginate large catalogs ([`6d29eb3`](https://github.com/Yawanaika/agy-market/commit/6d29eb362be549aeec5b251203fe134c8ff9312c))

**Full Changelog**: https://github.com/Yawanaika/agy-market/compare/v1.0.1...v1.0.2


## [v1.0.1] - 2026-12-10

### Features / 新增功能
- **sync**: prioritize antigravity-plugin/agy-plugin topic repos ahead of broad name searches ([`2eaad8a`](https://github.com/Yawanaika/agy-market/commit/2eaad8ac96354ebb3bf3ac88cab5947f7d2a6d04))

### Bug Fixes / 问题修复
- **catalog,ui**: resolve plugin logos, fix GFM README rendering, and expand GitHub sync to full paginated discovery ([`32685c7`](https://github.com/Yawanaika/agy-market/commit/32685c71190fa630348658e29b721443d4488a13))

**Full Changelog**: https://github.com/Yawanaika/agy-market/compare/v1.0.0...v1.0.1


## [v1.0.0] - 2026-12-10

### Features / 新增功能
- **core**: Native Google Antigravity plugin & SEP-1865 interactive MCP App console (`market_manager`, `open_market_console`, CLI, rules & skill).
- **discover**: Bilingual catalog discovery, natural-language synonym search, "Guess You Like" recommendations, screenshot carousel with Lightbox zoom, live README preview, and unified GitHub Discussions (giscus).
- **updates**: Inline Release Notes / Commit changelog preview, background periodic update checker (`6h / 12h / 3d / 7d`), and first-past-the-post automatic download region probe (`global` / `cn`).
- **sync**: Daily scheduled GitHub plugin crawler (`sync-github-plugins.mjs`), strict catalog schema validator (`validate-catalog.mjs`), and bilingual static Web Storefront with topical guides & end-to-end health check (`check-site-health.mjs`).
- **backup**: Portable JSON export/import, local timestamped history snapshots with one-click rollback, private GitHub Gist sync, and HTTPS WebDAV sync with remembered `0600` credentials, custom HTTP headers, and scheduled auto-backup.
- **operations**: Live batch Operations Queue (per-item progress, failure detail, single-item retry) and pre-install/installed runtime & Node.js compatibility checks.
- **presets & channels**: Built-in and custom plugin combination presets, plus market self-update channels (`stable` / `beta` / `dev`).

### Security / 安全加固
- **guardrails**: Default `--ignore-scripts`, static capability & red-line combination scanning, one-time SHA-256 `NEEDS_CONFIRMATION` challenges, SSRF-protected HTTPS WebDAV with secret redaction, and strict prohibition against editing `~/.gemini/config/config.json`.
