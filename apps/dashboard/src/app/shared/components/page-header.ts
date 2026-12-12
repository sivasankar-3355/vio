import { Component, input } from '@angular/core';

@Component({
  selector: 'vio-page-header',
  template: `
    <header class="page-heading">
      <div>
        <h1>{{ title() }}</h1>
        <p class="muted">{{ description() }}</p>
      </div>
      <ng-content />
    </header>
  `,
  styles: [
    `
      .page-heading {
        display: flex;
        align-items: center;
        justify-content: space-between;
        flex-wrap: wrap;
        gap: var(--space-3);
        margin-bottom: var(--space-6);
      }
      p {
        margin-top: var(--space-1);
      }
    `,
  ],
})
export class PageHeader {
  readonly title = input.required<string>();
  readonly description = input.required<string>();
}
