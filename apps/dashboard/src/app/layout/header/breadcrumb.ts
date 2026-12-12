import { Component, input } from '@angular/core';
import { RouterLink } from '@angular/router';
import { Breadcrumb } from '../../core/config/navigation';
import { Icon } from '../../shared/components/icon';

@Component({
  selector: 'vio-breadcrumb',
  imports: [RouterLink, Icon],
  template: `
    <nav aria-label="Breadcrumb">
      <ol>
        <li><span class="muted">Vio</span></li>
        @for (item of trail(); track item.label; let last = $last) {
          <li>
            <vio-icon name="chevron" />
            @if (last) {
              <span aria-current="page">{{ item.label }}</span>
            } @else {
              <a [routerLink]="item.path">{{ item.label }}</a>
            }
          </li>
        }
      </ol>
    </nav>
  `,
  styles: [
    `
      ol {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: var(--space-2);
        list-style: none;
        padding: 0;
        margin: 0;
      }
      li {
        display: flex;
        align-items: center;
        gap: var(--space-2);
      }
      vio-icon {
        color: var(--text-muted);
      }
      [aria-current] {
        font-weight: 600;
      }
    `,
  ],
})
export class BreadcrumbNav {
  readonly trail = input.required<readonly Breadcrumb[]>();
}
