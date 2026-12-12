import { Component } from '@angular/core';
import { EmptyState } from '../../shared/components/empty-state';
import { PageHeader } from '../../shared/components/page-header';
import { Panel } from '../../shared/components/panel';

@Component({
  selector: 'vio-findings',
  imports: [EmptyState, PageHeader, Panel],
  template: `
    <vio-page-header
      title="Findings"
      description="Review security findings and the evidence associated with them."
    />
    <vio-panel title="Security findings" icon="findings">
      <div class="table-scroll" tabindex="0" role="region" aria-label="Security findings table">
        <table class="data-table" aria-describedby="findings-empty">
          <thead>
            <tr>
              <th scope="col">Severity</th>
              <th scope="col">Finding title</th>
              <th scope="col">Repository</th>
              <th scope="col">Scanner</th>
              <th scope="col">Affected file</th>
              <th scope="col">Status</th>
            </tr>
          </thead>
          <tbody></tbody>
        </table>
      </div>
      <vio-empty-state
        id="findings-empty"
        icon="findings"
        title="No findings available"
        description="Security findings will appear when assessment results are available."
      />
    </vio-panel>
  `,
})
export class Findings {}
