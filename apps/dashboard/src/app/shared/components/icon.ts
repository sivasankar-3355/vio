import { Component, input } from '@angular/core';

export type IconName =
  | 'overview'
  | 'plus'
  | 'history'
  | 'findings'
  | 'shield'
  | 'critical'
  | 'high'
  | 'trend'
  | 'distribution'
  | 'coverage'
  | 'arrow'
  | 'menu'
  | 'chevron'
  | 'repository'
  | 'local';

@Component({
  selector: 'vio-icon',
  host: { 'aria-hidden': 'true' },
  styles: [':host { display: inline-flex; flex: none; }'],
  template: `
    <svg
      width="16"
      height="16"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      stroke-width="1.65"
      stroke-linecap="round"
      stroke-linejoin="round"
      focusable="false"
    >
      @switch (name()) {
        @case ('overview') {
          <rect x="3" y="3" width="7" height="7" rx="1" />
          <rect x="14" y="3" width="7" height="7" rx="1" />
          <rect x="3" y="14" width="7" height="7" rx="1" />
          <rect x="14" y="14" width="7" height="7" rx="1" />
        }
        @case ('plus') {
          <path d="M12 5v14M5 12h14" />
        }
        @case ('history') {
          <path d="M3 12a9 9 0 1 1 2.5 6.2M3 5v7h7m2-4v5l3 2" />
        }
        @case ('findings') {
          <path d="M7 3h7l4 4v14H6V3h1zm6 0v5h5M9 12h6m-6 4h6" />
        }
        @case ('shield') {
          <path d="M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11z" />
          <path d="m8.5 12 2.4 2.4 4.6-4.8" />
        }
        @case ('critical') {
          <path d="M9 3h6l6 6v6l-6 6H9l-6-6V9zM12 8v5m0 3h.01" />
        }
        @case ('high') {
          <path
            d="M10.3 4.6a2 2 0 0 1 3.4 0l7.7 13.5a2 2 0 0 1-1.7 2.9H4.3a2 2 0 0 1-1.7-2.9zM12 9v4m0 4h.01"
          />
        }
        @case ('trend') {
          <path d="M3 3v18h18M6 15l5-5 4 3 5-6" />
        }
        @case ('distribution') {
          <path d="M3 20h18M6 16v-4m6 4V5m6 11V8" />
        }
        @case ('coverage') {
          <path d="M8 3H3v5m13-5h5v5m0 8v5h-5M3 16v5h5m1-9 2 2 4-4" />
        }
        @case ('arrow') {
          <path d="M4 12h15m-6-6 6 6-6 6" />
        }
        @case ('menu') {
          <path d="M4 6h16M4 12h16M4 18h16" />
        }
        @case ('chevron') {
          <path d="m9 5 7 7-7 7" />
        }
        @case ('repository') {
          <path d="M6 3h13v17H6a2 2 0 0 1 0-4h13M4 18V5a2 2 0 0 1 2-2m2 4h7" />
        }
        @case ('local') {
          <rect x="3" y="4" width="18" height="13" rx="2" />
          <path d="M8 21h8m-4-4v4" />
        }
      }
    </svg>
  `,
})
export class Icon {
  readonly name = input.required<IconName>();
}
