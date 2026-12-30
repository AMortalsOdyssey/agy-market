import React, { useEffect, useMemo, useState } from 'react';
import { buildGithubMediaCandidates } from '../media';

export const PluginAvatar: React.FC<{
  name: string;
  displayName?: string;
  icon?: string | null;
  region?: 'global' | 'cn';
  customProxy?: string;
  size?: 'sm' | 'md' | 'lg';
}> = ({ name, displayName, icon, region = 'global', customProxy, size = 'md' }) => {
  const initials = (displayName || name).replace(/^(?:agy|antigravity)[-_]/i, '').slice(0, 2).toUpperCase() || 'AG';
  const candidates = useMemo(
    () => (icon ? buildGithubMediaCandidates(icon, region, customProxy) : []),
    [icon, region, customProxy],
  );
  const [idx, setIdx] = useState(0);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    setIdx(0);
    setFailed(false);
  }, [icon, region, customProxy]);

  const showImg = candidates.length > 0 && !failed;
  const sizeClass = size === 'lg' ? 'plugin-avatar-lg' : size === 'sm' ? 'plugin-avatar-sm' : '';

  return (
    <div className={`plugin-avatar ${sizeClass} ${showImg ? 'has-img' : ''}`.trim()}>
      {showImg ? (
        <img
          src={candidates[Math.min(idx, candidates.length - 1)]}
          alt={displayName || name}
          loading="lazy"
          decoding="async"
          referrerPolicy="no-referrer"
          onError={() => {
            if (idx + 1 < candidates.length) {
              setIdx((v) => v + 1);
            } else {
              setFailed(true);
            }
          }}
        />
      ) : (
        initials
      )}
    </div>
  );
};
