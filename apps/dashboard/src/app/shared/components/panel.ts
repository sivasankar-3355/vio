import { Component, input } from '@angular/core';
import { Icon, IconName } from './icon';

@Component({
  selector: 'vio-panel',
  imports: [Icon],
  template: `
    <section class="panel" [attr.aria-label]="title()">
      <header>
        <h2>
          @if (icon(); as panelIcon) {
            <vio-icon [name]="panelIcon" />
          }
          {{ title() }}
        </h2>
        <ng-content select="[panel-action]" />
      </header>
      <ng-content />
    </section>
  `,
  styles: [
    `
      :host {
        display: block;
        min-width: 0;
      }
      .panel {
        height: 100%;
        background: var(--panel);
        border: var(--line);
        border-radius: var(--radius);
        overflow: clip;
      }
      header {
        min-height: 47px;
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: var(--space-2);
        padding: var(--space-2) var(--space-4);
      }
      h2 {
        display: flex;
        align-items: center;
        gap: var(--space-2);
      }
      h2 vio-icon {
        color: var(--text-muted);
      }
    `,
  ],
})
export class Panel {
  readonly title = input.required<string>();
  readonly icon = input<IconName>();
}
