export interface GitHubRepository {
  canonicalUrl: string;
  owner: string;
  repository: string;
}

const repositoryPattern =
  /^https:\/\/github\.com(?::443)?\/([a-z0-9]+(?:-[a-z0-9]+)*)\/([a-z0-9._-]+)\/?$/i;

const reservedOwners = new Set([
  'about',
  'apps',
  'collections',
  'contact',
  'enterprise',
  'events',
  'explore',
  'features',
  'issues',
  'login',
  'marketplace',
  'new',
  'notifications',
  'organizations',
  'orgs',
  'pricing',
  'pulls',
  'search',
  'security',
  'settings',
  'site',
  'sponsors',
  'topics',
  'trending',
  'users',
]);

export function parseGitHubRepositoryUrl(input: unknown): GitHubRepository | null {
  if (typeof input !== 'string' || input.length > 200) return null;

  // Check the original string before the URL parser can normalize traversal, ports, or whitespace.
  const match = repositoryPattern.exec(input);
  if (!match || match[0] !== input) return null;

  const [, owner, segment] = match;
  const repository = segment.replace(/\.git$/i, '');
  if (
    owner.length > 39 ||
    reservedOwners.has(owner.toLowerCase()) ||
    repository.length > 100 ||
    repository === '' ||
    repository === '.' ||
    repository === '..' ||
    repository.toLowerCase().endsWith('.git')
  ) {
    return null;
  }

  const url = URL.parse(input);
  if (
    !url ||
    url.protocol !== 'https:' ||
    url.hostname !== 'github.com' ||
    url.port ||
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    (url.pathname !== `/${owner}/${segment}` && url.pathname !== `/${owner}/${segment}/`)
  ) {
    return null;
  }

  return { canonicalUrl: `https://github.com/${owner}/${repository}`, owner, repository };
}
