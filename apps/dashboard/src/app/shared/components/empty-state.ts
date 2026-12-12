import { Component, input } from '@angular/core';
import { Icon, IconName } from './icon';

@Component({
  selector: 'vio-empty-state',
  imports: [Icon],
  template: `
    <div class="empty-state">
      <span class="empty-icon"><vio-icon [name]="icon()" /></span>
      <strong>{{ title() }}</strong>
      <p class="muted">{{ description() }}</p>
      <ng-content />
    </div>
  `,
  styles: [
    `
      .empty-state {
        min-height: 134px;
        display: grid;
        align-content: center;
        justify-items: center;
        gap: var(--space-1);
        padding: var(--space-5) var(--space-4);
        text-align: center;
      }
      .empty-icon {
        display: inline-flex;
        padding: var(--space-2);
        margin-bottom: var(--space-1);
        color: var(--text-muted);
        background: var(--background);
        border: var(--line);
        border-radius: var(--radius);
      }
      strong {
        font-size: 0.875rem;
      }
      p {
        font-size: 0.8125rem;
        max-width: 34ch;
      }
    `,
  ],
})
export class EmptyState {
  readonly icon = input.required<IconName>();
  readonly title = input.required<string>();
  readonly description = input.required<string>();
}
