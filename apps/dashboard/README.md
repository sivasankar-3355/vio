# Vio Dashboard

The dashboard is Vio's security assessment console. It uses standalone Angular components, lazy Angular Router routes, Signals for local navigation state, Reactive Forms for repository URL input, and SCSS for styling. Nx manages the project using the `type:frontend` and `scope:dashboard` tags.

## Structure

- `src/app/core/config/` contains navigation metadata shared by routes and layout.
- `src/app/layout/` contains the application shell, sidebar, header, and breadcrumbs.
- `src/app/features/` contains the five lazy-loaded pages.
- `src/app/shared/components/` contains dashboard-only headings, panels, metrics, empty states, indicators, and icons.
- `src/styles/` contains semantic theme tokens, typography, form controls, and table styles.

## Routes

| Route | Page |
| --- | --- |
| `/overview` | Assessment metrics, findings panels, scanner coverage, and recent assessments |
| `/scans/new` | Public GitHub repository URL form |
| `/scans` | Scan history table |
| `/scans/:scanId` | Assessment details |
| `/findings` | Security findings table |

The root path and unknown routes redirect to `/overview`. The dashboard shows unavailable metrics and empty states until assessment data is integrated.

## Development

Run commands from the workspace root.

```sh
npm ci
npx nx serve dashboard
npx nx build dashboard
npx nx lint dashboard
npx nx test dashboard
npx tsc --noEmit -p apps/dashboard/tsconfig.app.json
```

The dev server is available at `http://localhost:4200`. The client-only production build is written to `dist/apps/dashboard/browser`. A static host must serve `index.html` for application routes.

## Design conventions

Use the semantic CSS properties in `src/styles/_tokens.scss` for neutral surfaces, violet accents, colors, spacing, focus, and severity and status styles. SCSS breakpoint tokens govern responsive layouts. Use compact 4px spacing increments, thin borders, small radii, native HTML controls, and visible text labels for severity and status. Fonts use locally available Inter or system sans-serif. Icons and the favicon ship with the application.

## Frontend security

Render repository content, scanner output, and remediation text using Angular's escaped template bindings. Keep sanitizer bypass, dynamic code execution, secrets, and internal service configuration out of frontend code and browser storage. The API Gateway is the sole planned backend interface. Client-side validation checks URL format for feedback. The API Gateway will validate the repository and authorize scan initiation. The form currently makes no network requests and starts no scans.
