import { Component, input } from '@angular/core';
import type { VulnerabilitySeverity } from '@vio/shared-types';

type IndicatorKind =
  | VulnerabilitySeverity
  | 'success'
  | 'warning'
  | 'error'
  | 'running'
  | 'pending';

const labels = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  informational: 'Informational',
  success: 'Completed',
  warning: 'Partial',
  error: 'Failed',
  running: 'Running',
  pending: 'Pending',
} satisfies Record<IndicatorKind, string>;

@Component({
  selector: 'vio-indicator',
  template: `
    <span
      class="indicator"
      [style.color]="'var(--' + kind() + ')'"
      [style.background]="'var(--' + kind() + '-bg)'"
      >{{ labels[kind()] }}</span
    >
  `,
  styles: [
    `
      .indicator {
        display: inline-block;
        padding: 2px var(--space-2);
        border-radius: var(--radius);
        font-size: 0.75rem;
        font-weight: 600;
      }
    `,
  ],
})
export class Indicator {
  protected readonly labels = labels;
  readonly kind = input.required<IndicatorKind>();
}
