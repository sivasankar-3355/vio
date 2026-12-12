import { TestBed } from '@angular/core/testing';
import { Router } from '@angular/router';
import { App } from './app';
import { appConfig } from './app.config';

describe('Dashboard navigation', () => {
  async function setup() {
    TestBed.configureTestingModule({ imports: [App], providers: appConfig.providers });
    const fixture = TestBed.createComponent(App);
    fixture.detectChanges();
    const router = TestBed.inject(Router);
    const root: unknown = fixture.nativeElement;
    if (!(root instanceof HTMLElement)) throw new Error('Expected dashboard host element');

    async function navigate(path: string): Promise<void> {
      await router.navigateByUrl(path);
      await fixture.whenStable();
      fixture.detectChanges();
    }

    return { root, router, navigate, fixture };
  }

  it.each([
    ['/', 'Security Overview', '/overview'],
    ['/missing/page', 'Security Overview', '/overview'],
    ['/scans/new', 'New Scan', '/scans/new'],
    ['/scans', 'Scan History', '/scans'],
    ['/scans/assessment-123', 'Assessment Details', '/scans/assessment-123'],
    ['/findings', 'Findings', '/findings'],
  ])('renders %s with the expected heading', async (path, heading, resolved) => {
    const { root, router, navigate } = await setup();
    await navigate(path);
    expect(router.url).toBe(resolved);
    expect(root.querySelector('main h1')?.textContent).toBe(heading);
  });

  it('highlights only New Scan, even with a query string', async () => {
    const { root, navigate } = await setup();
    await navigate('/scans/new?source=overview');
    const active = root.querySelectorAll('nav[aria-label="Primary"] [aria-current]');
    expect(active).toHaveLength(1);
    expect(active[0].getAttribute('href')).toBe('/scans/new');
    expect(active[0].getAttribute('aria-current')).toBe('page');
  });

  it('highlights Scan History on the detail page and links its breadcrumb back', async () => {
    const { root, navigate, fixture, router } = await setup();
    await navigate('/scans/assessment-123');
    expect(
      root
        .querySelector('nav[aria-label="Primary"] [aria-current="location"]')
        ?.getAttribute('href'),
    ).toBe('/scans');
    expect(
      root.querySelector('nav[aria-label="Breadcrumb"] [aria-current="page"]')?.textContent,
    ).toBe('Assessment Details');
    expect(root.querySelector('main code')?.textContent).toBe('assessment-123');
    root.querySelector<HTMLAnchorElement>('nav[aria-label="Breadcrumb"] a[href="/scans"]')?.click();
    await fixture.whenStable();
    expect(router.url).toBe('/scans');
  });

  it('shows actionable validation for rejected URLs and accepts a valid format', async () => {
    const { root, navigate, fixture } = await setup();
    await navigate('/scans/new');
    const input = root.querySelector<HTMLInputElement>('#repository-url');
    const submit = root.querySelector<HTMLButtonElement>('button[type="submit"]');
    if (!input || !submit) throw new Error('Expected the repository form');

    const submitUrl = (value: string): void => {
      input.value = value;
      input.dispatchEvent(new Event('input'));
      submit.click();
      fixture.detectChanges();
    };

    submitUrl('https://github.com.example.test/owner/repo');
    expect(input.getAttribute('aria-invalid')).toBe('true');
    expect(root.querySelector('[role="alert"]')?.textContent).toContain(
      'Enter a GitHub repository URL',
    );

    submitUrl('https://github.com/owner/repository');
    expect(input.getAttribute('aria-invalid')).toBe('false');
    expect(root.querySelector('[role="alert"]')).toBeNull();
    expect(root.querySelector('[role="status"]')?.textContent).toContain('URL format accepted');
  });

  it('renders a markup-like assessment identifier as text', async () => {
    const { root, navigate } = await setup();
    const identifier = '<strong data-test="repository-markup">fixture</strong>';
    await navigate(`/scans/${encodeURIComponent(identifier)}`);
    const displayedId = root.querySelector('main code');
    expect(displayedId?.textContent).toBe(identifier);
    expect(displayedId?.children).toHaveLength(0);
  });

  it('toggles primary navigation and closes it after following a link', async () => {
    const { root, router, navigate, fixture } = await setup();
    await navigate('/overview');
    const toggle = root.querySelector<HTMLButtonElement>('button[aria-controls="primary-sidebar"]');
    expect(toggle?.getAttribute('aria-expanded')).toBe('false');
    toggle?.click();
    fixture.detectChanges();
    expect(toggle?.getAttribute('aria-expanded')).toBe('true');
    root.querySelector<HTMLAnchorElement>('nav[aria-label="Primary"] a[href="/findings"]')?.click();
    await fixture.whenStable();
    fixture.detectChanges();
    expect(toggle?.getAttribute('aria-expanded')).toBe('false');
    expect(router.url).toBe('/findings');
  });
});
