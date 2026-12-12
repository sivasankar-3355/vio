import { Routes } from '@angular/router';
import { navigation } from './core/config/navigation';

export const appRoutes: Routes = [
  { path: '', pathMatch: 'full', redirectTo: 'overview' },
  {
    path: 'overview',
    data: { section: navigation[0] },
    loadComponent: () => import('./features/overview/overview').then((m) => m.Overview),
  },
  {
    path: 'scans/new',
    data: { section: navigation[1] },
    loadComponent: () => import('./features/new-scan/new-scan').then((m) => m.NewScan),
  },
  {
    path: 'scans',
    pathMatch: 'full',
    data: { section: navigation[2] },
    loadComponent: () => import('./features/scan-history/scan-history').then((m) => m.ScanHistory),
  },
  {
    path: 'scans/:scanId',
    data: { section: navigation[2], detail: 'Assessment Details' },
    loadComponent: () => import('./features/scan-details/scan-details').then((m) => m.ScanDetails),
  },
  {
    path: 'findings',
    data: { section: navigation[3] },
    loadComponent: () => import('./features/findings/findings').then((m) => m.Findings),
  },
  { path: '**', redirectTo: 'overview' },
];
