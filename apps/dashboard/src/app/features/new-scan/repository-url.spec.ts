import { FormControl } from '@angular/forms';
import { githubRepositoryValidator, isGitHubRepositoryUrl } from './repository-url';

describe('GitHub repository URL validation', () => {
  it.each([
    'https://github.com/nx/nx',
    'https://github.com/angular-community/example.repo/',
    'https://github.com/owner/repository.git',
    ' HTTPS://GITHUB.COM/Owner/Repository ',
  ])('accepts %s', (value) => expect(isGitHubRepositoryUrl(value)).toBe(true));

  it.each([
    'http://github.com/owner/repository',
    'git@github.com:owner/repository.git',
    'https://www.github.com/owner/repository',
    'https://github.com.example.com/owner/repository',
    'https://github.com@elsewhere.test/owner/repository',
    'https://user:password@github.com/owner/repository',
    'https://github.com:443/owner/repository',
    'https://github.com/owner',
    'https://github.com/owner/',
    'https://github.com/owner/.git',
    'https://github.com/owner/..',
    'https://github.com/owner/%2E%2E',
    'https://github.com/owner/repo/issues',
    'https://github.com/owner/repo/tree/main',
    'https://github.com/topics/typescript',
    'https://github.com/marketplace/actions',
    'https://github.com/settings/profile',
    'https://github.com/owner/repo?tab=readme',
    'https://github.com/owner/repo#readme',
    'https://github.com/owner//repo',
    'https://github.com/owner/re po',
    'github.com/owner/repo',
  ])('rejects %s', (value) => expect(isGitHubRepositoryUrl(value)).toBe(false));

  it('reports a required error for whitespace-only input', () => {
    expect(githubRepositoryValidator(new FormControl('   '))).toEqual({ required: true });
  });
});
