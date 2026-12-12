# Shared Libraries

Reusable TypeScript contracts, adapters, and utilities live here. See [component boundaries](../docs/README.md) for allowed imports.

Each library has an Nx project, a strict TypeScript build, inferred ESLint linting, and a public `src/index.ts` entry point. Import it as `@vio/<library>` using the root TypeScript paths. Private package metadata gives Nx the same names when compiling against built declarations. The libraries use the existing root npm installation and build into `dist/libs/<library>`.

Module 1.6 implements the Shared Types contracts. The other eight entry points are empty. Dedicated tests belong with the functionality they cover.
