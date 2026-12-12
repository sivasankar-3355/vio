import { AbstractControl, ValidationErrors } from '@angular/forms';

// Match the original input before URL parsing can normalize paths, encoded data, or ports.
const repositoryPattern = /^https:\/\/github\.com\/([a-z0-9]+(?:-[a-z0-9]+)*)\/([a-z0-9._-]+)\/?$/i;
const siteSections = new Set([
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

export function isGitHubRepositoryUrl(value: string): boolean {
  const match = repositoryPattern.exec(value.trim());
  if (!match || siteSections.has(match[1].toLowerCase())) return false;

  const repository = match[2].replace(/\.git$/i, '');
  return repository !== '' && repository !== '.' && repository !== '..';
}

export function githubRepositoryValidator(control: AbstractControl): ValidationErrors | null {
  const value: unknown = control.value;
  if (typeof value !== 'string' || !value.trim()) return { required: true };
  return isGitHubRepositoryUrl(value) ? null : { githubRepositoryUrl: true };
}
