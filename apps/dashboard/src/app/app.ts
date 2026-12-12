import { Component } from '@angular/core';
import { AppShell } from './layout/app-shell/app-shell';

@Component({
  selector: 'vio-root',
  imports: [AppShell],
  template: '<vio-app-shell />',
})
export class App {}
