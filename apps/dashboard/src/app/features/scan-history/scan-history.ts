import { Component } from '@angular/core';
import { RouterLink } from '@angular/router';
import { EmptyState } from '../../shared/components/empty-state';
import { Icon } from '../../shared/components/icon';
import { PageHeader } from '../../shared/components/page-header';
import { Panel } from '../../shared/components/panel';

@Component({
  selector: 'vio-scan-history',
  imports: [EmptyState, Icon, PageHeader, Panel, RouterLink],
  template: `
    <vio-page-header
      title="Scan History"
      description="Review repository assessments and execution status."
    >
      <a class="button" routerLink="/scans/new"><vio-icon name="plus" /> New Scan</a>
    </vio-page-header>
    <vio-panel title="Assessments" icon="history">
      <div class="table-scroll" tabindex="0" role="region" aria-label="Scan history table">
        <table class="data-table" aria-describedby="scan-history-empty">
          <thead>
            <tr>
              <th scope="col">Repository</th>
              <th scope="col">Scan status</th>
              <th scope="col">Findings count</th>
              <th scope="col">Critical findings</th>
              <th scope="col">Started at</th>
              <th scope="col">Duration</th>
            </tr>
          </thead>
          <tbody></tbody>
        </table>
      </div>
      <vio-empty-state
        id="scan-history-empty"
        icon="history"
        title="No assessments yet"
        description="Completed and in-progress scans will appear here when scan execution is available."
      />
    </vio-panel>
  `,
})
export class ScanHistory {}
