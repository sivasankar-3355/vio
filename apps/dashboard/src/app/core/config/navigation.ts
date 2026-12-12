export const navigation = [
  { path: '/overview', label: 'Overview', icon: 'overview' },
  { path: '/scans/new', label: 'New Scan', icon: 'plus' },
  { path: '/scans', label: 'Scan History', icon: 'history' },
  { path: '/findings', label: 'Findings', icon: 'findings' },
] as const;

export interface Breadcrumb {
  readonly label: string;
  readonly path: string;
}
