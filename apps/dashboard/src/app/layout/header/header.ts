import { Component, input, output } from '@angular/core';
import { Breadcrumb } from '../../core/config/navigation';
import { Icon } from '../../shared/components/icon';
import { BreadcrumbNav } from './breadcrumb';

@Component({
  selector: 'vio-header',
  imports: [BreadcrumbNav, Icon],
  template: `
    <header>
      <button
        type="button"
        class="menu"
        aria-label="Toggle primary navigation"
        aria-controls="primary-sidebar"
        [attr.aria-expanded]="expanded()"
        (click)="menuToggle.emit()"
      >
        <vio-icon name="menu" />
      </button>
      <vio-breadcrumb [trail]="trail()" />
      <span class="workspace"><vio-icon name="local" /> Local workspace</span>
    </header>
  `,
  styleUrl: './header.scss',
})
export class Header {
  readonly trail = input.required<readonly Breadcrumb[]>();
  readonly expanded = input.required<boolean>();
  readonly menuToggle = output<void>();
}
