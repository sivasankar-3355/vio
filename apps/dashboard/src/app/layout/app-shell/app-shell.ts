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
  private readonly routeData = toSignal(this.router.events.pipe(
    filter((event) => event instanceof NavigationEnd),
    map(() => this.router.routerState.snapshot.root.firstChild?.data),
  ));

  protected readonly menuOpen = signal(false);
  protected readonly section = computed((): Breadcrumb | undefined => this.routeData()?.['section']);
  protected readonly detail = computed((): string | undefined => this.routeData()?.['detail']);
  protected readonly trail = computed((): readonly Breadcrumb[] => {
    const section = this.section();
    const detail = this.detail();
    if (!section) return [];
    return detail ? [section, { label: detail, path: '' }] : [section];
  });
}
