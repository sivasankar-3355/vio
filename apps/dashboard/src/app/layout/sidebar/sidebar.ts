import { Component, input, output } from '@angular/core';
import { RouterLink } from '@angular/router';
import { navigation } from '../../core/config/navigation';
import { Icon } from '../../shared/components/icon';

@Component({
  selector: 'vio-sidebar',
  imports: [RouterLink, Icon],
  template: `
    <a class="brand" routerLink="/overview" (click)="navigate.emit()">
      <span class="brand-mark" aria-hidden="true">
        <svg width="17" height="17" viewBox="0 0 24 24" fill="none" focusable="false">
          <path
            d="m5 5 7 14 7-14"
            stroke="currentColor"
            stroke-width="2.7"
            stroke-linecap="round"
            stroke-linejoin="round"
          />
        </svg>
      </span>
      Vio
    </a>
    <nav aria-label="Primary">
      @for (item of items; track item.path) {
        <a
          [routerLink]="item.path"
          [class.active]="currentPath() === item.path"
          [attr.aria-current]="currentPath() === item.path ? currentType() : null"
          (click)="navigate.emit()"
        >
          <vio-icon [name]="item.icon" />
          {{ item.label }}
        </a>
      }
    </nav>
  `,
  styles: [
    `
      :host {
        display: block;
      }
      .brand {
        display: flex;
        gap: var(--space-2);
        align-items: center;
        height: 54px;
        padding-inline: var(--space-4);
        border-bottom: var(--line);
        color: var(--text);
        font-size: 1.25rem;
        font-weight: 700;
        letter-spacing: -0.04em;
        text-decoration: none;
      }
      .brand-mark {
        display: grid;
        place-items: center;
        background: var(--violet);
        color: var(--on-primary);
        width: 27px;
        height: 27px;
        border-radius: var(--radius);
      }
      nav {
        display: grid;
        gap: var(--space-1);
        padding: var(--space-4) var(--space-3);
      }
      nav a {
        display: flex;
        align-items: center;
        gap: var(--space-3);
        min-height: 38px;
        padding-inline: var(--space-3);
        border-inline-start: 2px solid transparent;
        border-radius: var(--radius);
        color: var(--text-muted);
        font-weight: 550;
        text-decoration: none;
      }
      nav a:hover {
        background: var(--background);
        color: var(--text);
      }
      nav a.active {
        background: var(--violet-subtle);
        border-inline-start-color: var(--violet);
        color: var(--violet-active);
      }
    `,
  ],
})
export class Sidebar {
  protected readonly items = navigation;
  readonly currentPath = input<string>();
  readonly currentType = input<'page' | 'location'>('page');
  readonly navigate = output<void>();
}
