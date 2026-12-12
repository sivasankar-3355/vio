import { Component, inject } from '@angular/core';
import { toSignal } from '@angular/core/rxjs-interop';
import { ActivatedRoute } from '@angular/router';
import { map } from 'rxjs';
import { EmptyState } from '../../shared/components/empty-state';
import { PageHeader } from '../../shared/components/page-header';
import { Panel } from '../../shared/components/panel';

@Component({
  selector: 'vio-scan-details',
  imports: [EmptyState, PageHeader, Panel],
  templateUrl: './scan-details.html',
  styleUrl: './scan-details.scss',
})
export class ScanDetails {
  protected readonly scanId = toSignal(
    inject(ActivatedRoute).paramMap.pipe(map((params) => params.get('scanId'))),
  );
}
