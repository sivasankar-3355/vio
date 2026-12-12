import { Component } from '@angular/core';
import { RouterLink } from '@angular/router';
import { EmptyState } from '../../shared/components/empty-state';
import { Icon } from '../../shared/components/icon';
import { PageHeader } from '../../shared/components/page-header';
import { Panel } from '../../shared/components/panel';
import { SummaryMetric } from '../../shared/components/summary-metric';

@Component({
  selector: 'vio-overview',
  imports: [EmptyState, Icon, PageHeader, Panel, RouterLink, SummaryMetric],
  templateUrl: './overview.html',
  styleUrl: './overview.scss',
})
export class Overview {}
