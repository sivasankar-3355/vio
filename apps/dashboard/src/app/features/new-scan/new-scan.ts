import { Component, signal } from '@angular/core';
import { FormControl, ReactiveFormsModule } from '@angular/forms';
import { Icon } from '../../shared/components/icon';
import { PageHeader } from '../../shared/components/page-header';
import { Panel } from '../../shared/components/panel';
import { githubRepositoryValidator } from './repository-url';

@Component({
  selector: 'vio-new-scan',
  imports: [Icon, PageHeader, Panel, ReactiveFormsModule],
  templateUrl: './new-scan.html',
  styleUrl: './new-scan.scss',
})
export class NewScan {
  protected readonly repository = new FormControl('', {
    nonNullable: true,
    validators: githubRepositoryValidator,
  });
  protected readonly validSubmission = signal(false);

  protected submit(input: HTMLInputElement): void {
    this.repository.markAsTouched();
    this.validSubmission.set(this.repository.valid);
    if (this.repository.invalid) input.focus();
  }
}
