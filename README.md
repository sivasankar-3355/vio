# Vio

Vio is an AI-assisted security assessment workspace for public GitHub repositories. The current foundation includes an Angular dashboard, an Express API Gateway, and nine Nx libraries. See the [roadmap](ROADMAP.md) and [progress log](PROGRESS.md) for implementation status.

## Local development

Use Node.js 22.20.0 or a newer patch in the 22.x release line and npm 10.9.3. Nx 24.1.1 and TypeScript are installed from the lockfile.

```sh
npm ci --ignore-scripts --no-audit
npx nx serve dashboard
```

Run commands from the repository root. To run the API, [initialize and start local MongoDB](infrastructure/docker/mongodb/README.md), then run `npx nx serve api`. The dashboard serves on `http://localhost:4200` and the API Gateway defaults to `http://127.0.0.1:3000`. The explicit audit command below performs dependency security checks. The current build toolchain uses platform binaries distributed through npm optional dependencies. Keep optional dependencies enabled.

| Command                | Purpose                                                      |
| ---------------------- | ------------------------------------------------------------ |
| `npm run lint`         | Lint registered projects with ESLint                         |
| `npm run format`       | Format workspace code, configuration, and the root README    |
| `npm run format:check` | Check those files with Prettier                              |
| `npm run typecheck`    | Type-check applications, libraries and worker source         |
| `npm run build`        | Build registered apps and libraries                          |
| `npm run audit`        | Report npm advisories and fail for high or critical findings |
| `npm run verify`       | Run format check, lint, type check, then build               |

`verify` works offline after installation. Audit requires access to the npm registry. Use `npm audit --omit=dev` for a production-dependency view. Local build tasks use bounded Nx parallelism and the workspace cache. Use `npx nx graph` to inspect source dependencies.

## Engineering conventions

- Format with Prettier using two spaces, a 100-character print width, single quotes in TypeScript, semicolons, trailing commas where supported, and LF. EditorConfig supplies matching whitespace defaults. The formatter leaves existing architecture and component Markdown, generated output, and the npm lockfile alone.
- Follow strict TypeScript and Angular template checking. Lint includes typed checks for unsafe access and promise handling, Angular template correctness and accessibility, and [Nx import boundaries](docs/README.md#workspace-enforcement). Register future projects with the documented tags, an ESLint config extending the root config, and matching TypeScript configurations.
- This checkout has no automated test suites. Earlier verification results are recorded in [PROGRESS.md](PROGRESS.md).

## Environment and credentials

Each backend service owns and documents its environment schema and validates configuration at startup. Supply only that service's inputs and credentials. Invalid required settings must stop startup. Limit validation diagnostics to safe field names and keep values and credentials out of logs. Apply the same model to future agents and workers when initialized. Use a service-local, non-sensitive `.env.example` for documented settings. Keep secrets out of frontend code and configuration.

The API Gateway defaults to loopback and requires a MongoDB URI for its dedicated application user. Use [the environment example](apps/api/.env.example) for optional settings. Process variables take precedence over the file. See the [API configuration reference](apps/api/README.md#environment) for supported values. Ignore rules cover common local credentials, private keys, environment overrides, and runtime files. Review staged changes for credentials, including files with unexpected names.

## CI and dependencies

The [CI workflow](.github/workflows/ci.yml) targets pull requests into `main` and pushes to `main`. It installs locked dependencies with lifecycle scripts disabled, then checks formatting, lint, types, npm advisories, and builds. It uses SHA-pinned GitHub actions and read-only repository access.

- Runtime dependencies support Angular UI, forms and routing, with RxJS and tslib, and the Express HTTP server with Zod validation, dotenv configuration, Helmet headers, CORS, rate limiting, Pino HTTP logging, and Mongoose database connectivity.
- Development dependencies provide Nx and Angular builders and schematics, TypeScript and HTTP type declarations, ESLint with Angular, TypeScript and Nx rules, and Prettier.
- See the [dependency audit baseline](PROGRESS.md#dependency-audit-baseline) for outstanding advisories. Audit reports known issues in the installed dependency graph. The current apps are a trusted-local foundation with placeholder assessment pages and health endpoints.

[Architecture v1.0](ARCHITECTURE.md) governs runtime responsibilities and deployment boundaries.
