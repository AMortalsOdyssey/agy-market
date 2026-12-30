const CN_GITHUB_MEDIA_PROXIES = ['https://ghfast.top/', 'https://gh-proxy.com/'];

/**
 * Build prioritized image/icon candidate URLs for GitHub raw/repo media assets,
 * respecting user custom HTTPS proxy and CN/global download region routing.
 */
export function buildGithubMediaCandidates(
  src: string,
  region: 'global' | 'cn',
  customProxy?: string,
): string[] {
  const trimmed = src.trim();
  if (!trimmed) return [];
  if (trimmed.startsWith('data:image/')) return [trimmed];
  const isGithubRaw = /^https:\/\/(?:raw\.githubusercontent\.com|github\.com\/)/i.test(trimmed);
  if (!isGithubRaw) return [trimmed];

  const out: string[] = [];
  const normCustom = customProxy?.trim()
    ? customProxy.trim().endsWith('/')
      ? customProxy.trim()
      : `${customProxy.trim()}/`
    : '';
  if (normCustom && /^https:\/\//i.test(normCustom)) {
    out.push(`${normCustom}${trimmed}`);
  }
  if (region === 'cn') {
    for (const p of CN_GITHUB_MEDIA_PROXIES) {
      const u = `${p}${trimmed}`;
      if (!out.includes(u)) out.push(u);
    }
    if (!out.includes(trimmed)) out.push(trimmed);
  } else {
    if (!out.includes(trimmed)) out.push(trimmed);
    for (const p of CN_GITHUB_MEDIA_PROXIES) {
      const u = `${p}${trimmed}`;
      if (!out.includes(u)) out.push(u);
    }
  }
  return out;
}
