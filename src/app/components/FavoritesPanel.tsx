import React, { useMemo, useState } from 'react';
import { Bookmark, Check, ExternalLink, Search, Trash2 } from 'lucide-react';
import { bridge } from '../bridge';
import { callAppManageWithConfirm } from '../confirm-manage';
import { pickLocalized, t } from '../i18n';
import type { AppServerState, CatalogPlugin, ConfirmationChallenge, Locale } from '../types';
import { PluginAvatar } from './PluginAvatar';

interface Props {
  state: AppServerState;
  locale: Locale;
  onRefresh: () => Promise<void>;
  onToast: (msg: string) => void;
  onConfirmChallenge?: (challenge: ConfirmationChallenge) => Promise<boolean>;
}

export const FavoritesPanel: React.FC<Props> = ({ state, locale, onRefresh, onToast, onConfirmChallenge }) => {
  const [query, setQuery] = useState('');
  const [installingId, setInstallingId] = useState<string | null>(null);

  const catalogByKey = useMemo(() => {
    const map = new Map<string, CatalogPlugin>();
    for (const c of state.catalog) {
      map.set(c.id.toLowerCase(), c);
      map.set(c.name.toLowerCase(), c);
    }
    return map;
  }, [state.catalog]);
  const installedNames = useMemo(() => new Set(state.installed.map((p) => p.name.toLowerCase())), [state.installed]);

  const catalogPaginationComplete =
    typeof state.catalogTotal !== 'number' || state.catalog.length >= state.catalogTotal;
  const hasFailedSource = state.sources.some((s) => s.status === 'failed');

  const { activeFavs, staleIds } = useMemo(() => {
    const active: CatalogPlugin[] = [];
    const stale: string[] = [];
    for (const id of state.favorites) {
      const found = catalogByKey.get(id.toLowerCase());
      if (found) active.push(found);
      else stale.push(id);
    }
    const q = query.trim().toLowerCase();
    const filtered = q
      ? active.filter((p) =>
          `${p.name} ${p.displayName ?? ''} ${p.description.zh} ${p.description.en}`.toLowerCase().includes(q),
        )
      : active;
    return { activeFavs: filtered, staleIds: stale };
  }, [state.favorites, catalogByKey, query]);

  const installFav = async (p: CatalogPlugin) => {
    setInstallingId(p.id);
    try {
      const res = await callAppManageWithConfirm(
        {
          op: 'install',
          sourceKind: 'catalog',
          spec: p.id,
        },
        onConfirmChallenge,
      );
      if (res.ok) {
        onToast(`${locale === 'zh' ? '已安装' : 'Installed'} ${p.displayName || p.name}`);
        await onRefresh();
      } else {
        onToast(res.error ?? 'Install failed');
      }
    } finally {
      setInstallingId(null);
    }
  };

  return (
    <div>
      <div className="section-bar">
        <div className="search-wrap">
          <Search size={14} className="search-icon" />
          <input
            className="input"
            value={query}
            placeholder={t(locale, 'searchPlaceholder')}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
        {catalogPaginationComplete && !hasFailedSource && staleIds.length > 0 && (
          <button
            className="btn btn-danger"
            onClick={async () => {
              const res = await bridge.callTool<{ removed: string[]; skipped?: boolean; reason?: string }>(
                'app_organize',
                { op: 'prune_favorites' },
              );
              await onRefresh();
              if (res.ok && res.data?.skipped) {
                onToast(res.data.reason ?? (locale === 'zh' ? '部分目录源加载失败，已跳过清理' : 'Skipped pruning due to failed catalog source'));
              } else if (res.ok && res.data) {
                onToast(`${locale === 'zh' ? '已清理' : 'Pruned'} ${res.data.removed.length}`);
              } else {
                onToast(res.error ?? 'Prune failed');
              }
            }}
          >
            <Trash2 size={13} /> {t(locale, 'pruneFavorites')} ({staleIds.length})
          </button>
        )}
      </div>

      {activeFavs.length === 0 ? (
        <div className="empty-state">{t(locale, 'emptyFavorites')}</div>
      ) : (
        <div className="card-grid">
          {activeFavs.map((plugin) => {
            const isInstalled = installedNames.has(plugin.name.toLowerCase());
            return (
              <div key={plugin.id} className="card">
                <div className="card-head">
                  <div className="card-title-wrap">
                    <PluginAvatar
                      name={plugin.name}
                      displayName={plugin.displayName}
                      icon={plugin.icon}
                      region={state.settings.region}
                      customProxy={state.settings.githubProxy}
                    />
                    <div style={{ minWidth: 0 }}>
                      <div className="card-title">{plugin.displayName || plugin.name}</div>
                      <div className="card-meta">
                        <span>@{plugin.owner}</span>
                        {plugin.version && <span>v{plugin.version}</span>}
                      </div>
                    </div>
                  </div>
                  <button
                    className="btn btn-sm btn-icon btn-primary"
                    onClick={async () => {
                      await bridge.callTool('app_organize', { op: 'toggle_favorite', pluginId: plugin.id });
                      await onRefresh();
                    }}
                  >
                    <Bookmark size={13} />
                  </button>
                </div>
                <div className="card-desc">{pickLocalized(plugin.description, locale)}</div>
                <div className="card-footer">
                  <button className="btn btn-sm" onClick={() => void bridge.openExternalUrl(plugin.url)}>
                    <ExternalLink size={11} /> {t(locale, 'openRepo')}
                  </button>
                  {isInstalled ? (
                    <span className="badge badge-success" style={{ padding: '4px 8px' }}>
                      <Check size={11} /> {t(locale, 'installedBadge')}
                    </span>
                  ) : (
                    <button
                      className="btn btn-sm btn-primary"
                      disabled={installingId === plugin.id}
                      onClick={() => void installFav(plugin)}
                    >
                      {installingId === plugin.id ? t(locale, 'installing') : t(locale, 'install')}
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};
