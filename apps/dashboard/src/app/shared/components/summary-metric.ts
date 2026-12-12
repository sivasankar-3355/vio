import { Component, input } from '@angular/core';
import { Icon, IconName } from './icon';

@Component({
  selector: 'vio-summary-metric',
  imports: [Icon],
  template: `
    <dl class="metric">
      <dt>
        <span class="metric-icon" [class]="tone()"><vio-icon [name]="icon()" /></span>{{ label() }}
      </dt>
      <dd>
        @if (value() !== null) {
          {{ value() }}
        } @else {
          <span aria-hidden="true">—</span><span class="sr-only">Unavailable</span>
        }
      </dd>
    </dl>
  `,
  styles: [
    `
      .metric {
        height: 100%;
        padding: var(--space-4);
        background: var(--panel);
        border: var(--line);
        border-radius: var(--radius);
      }
      dt {
        display: flex;
        align-items: center;
        gap: var(--space-2);
        color: var(--text-muted);
        font-weight: 600;
      }
      dd {
        margin-top: var(--space-2);
        font-size: 1.5rem;
        line-height: 1.2;
        font-variant-numeric: tabular-nums;
      }
      .metric-icon {
        display: inline-flex;
        padding: 5px;
        border-radius: var(--radius);
        background: var(--violet-subtle);
        color: var(--violet-active);
      }
      .critical {
        color: var(--critical);
        background: var(--critical-bg);
      }
      .high {
        color: var(--high);
        background: var(--high-bg);
      }
    `,
  ],
})
export class SummaryMetric {
  readonly label = input.required<string>();
  readonly icon = input.required<IconName>();
  readonly tone = input<'neutral' | 'critical' | 'high'>('neutral');
  readonly value = input<number | null>(null);
}
