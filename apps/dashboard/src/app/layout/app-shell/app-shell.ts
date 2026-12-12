import { Component, computed, inject, signal } from '@angular/core';
import { toSignal } from '@angular/core/rxjs-interop';
import { NavigationEnd, Router, RouterOutlet } from '@angular/router';
import { filter, map } from 'rxjs';
import { Breadcrumb } from '../../core/config/navigation';
import { Header } from '../header/header';
import { Sidebar } from '../sidebar/sidebar';

@Component({
  selector: 'vio-app-shell',
  imports: [Header, Sidebar, RouterOutlet],
  templateUrl: './app-shell.html',
  styleUrl: './app-shell.scss',
})
export class AppShell {
  private readonly router = inject(Router);
  private readonly routeData = toSignal(
    this.router.events.pipe(
      filter((event) => event instanceof NavigationEnd),
      map(() => this.router.routerState.snapshot.root.firstChild?.data),
    ),
  );

  protected readonly menuOpen = signal(false);
  protected readonly section = computed((): Breadcrumb | undefined => {
    const section: unknown = this.routeData()?.['section'];
    if (
      typeof section === 'object' &&
      section !== null &&
      'label' in section &&
      typeof section.label === 'string' &&
      'path' in section &&
      typeof section.path === 'string'
    ) {
      return { label: section.label, path: section.path };
    }
    return undefined;
  });
  protected readonly detail = computed(() => {
    const detail: unknown = this.routeData()?.['detail'];
    return typeof detail === 'string' ? detail : undefined;
  });
  protected readonly trail = computed((): readonly Breadcrumb[] => {
    const section = this.section();
    const detail = this.detail();
    if (!section) return [];
    return detail ? [section, { label: detail, path: '' }] : [section];
  });
}
