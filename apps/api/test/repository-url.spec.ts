import { describe, expect, it } from 'vitest';
import { parseGitHubRepositoryUrl } from '../src/validators/repository-url';

describe('GitHub repository URL validation', () => {
  it.each([
    'https://github.com/octo-org/Repo_1.test',
    'https://github.com/octo-org/Repo_1.test.git',
    'https://github.com/octo-org/Repo_1.test.git/',
    'HTTPS://GITHUB.COM:443/octo-org/Repo_1.test',
  ])('canonicalizes %s', (url) => {
    expect(parseGitHubRepositoryUrl(url)).toEqual({
      canonicalUrl: 'https://github.com/octo-org/Repo_1.test',
      owner: 'octo-org',
      repository: 'Repo_1.test',
    });
  });

  it.each([
    'http://github.com/owner/repo',
    'https://example.com/owner/repo',
    'https://github.com.example.com/owner/repo',
    'https://www.github.com/owner/repo',
    'https://github.com./owner/repo',
    'https://ｇithub.com/owner/repo',
    'https://user:password@github.com/owner/repo',
    'https://@github.com/owner/repo',
    'https://localhost/owner/repo',
    'https://127.0.0.1/owner/repo',
    'https://192.168.1.1/owner/repo',
    'https://[::1]/owner/repo',
    'ftp://github.com/owner/repo',
    'https://github.com:444/owner/repo',
    'https://github.com:0443/owner/repo',
    'https://github.com:/owner/repo',
    'https://github.com/owner/repo/tree/main',
    'https://github.com/topics/typescript',
    'https://github.com/owner/repo?key=value',
    'https://github.com/owner/repo?',
    'https://github.com/owner/repo#fragment',
    'https://github.com/owner/repo#',
    'https://github.com/owner%2frepo',
    'https://github.com/owner/repo%252f',
    'https://github.com/%2e/owner/repo',
    'https://github.com/owner/%2E%2E',
    'https://github.com/dot/../owner/repo',
    'https://github.com/owner/..',
    'https://github.com/owner/...git',
    'https://github.com/owner/.git',
    'https://github.com/owner/repo.git.git',
    'https://github.com/owner',
    'https://github.com//owner/repo',
    'https://github.com/owner/repo//',
    'https://github.com/owner\\repo',
    'https://github.com/owner/repo\n',
    ' https://github.com/owner/repo',
    'https://github.com/a--b/repo',
    `https://github.com/${'a'.repeat(40)}/repo`,
    `https://github.com/owner/${'b'.repeat(101)}`,
    'https:github.com/owner/repo',
    'not a URL',
    123,
    null,
  ])('rejects %j', (url) => {
    expect(parseGitHubRepositoryUrl(url)).toBeNull();
  });
});
