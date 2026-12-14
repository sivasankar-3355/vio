import { builtinModules } from 'node:module';
import { fileURLToPath } from 'node:url';
import nx from '@nx/eslint-plugin';
import prettier from 'eslint-config-prettier/flat';

const workspaceRoot = fileURLToPath(new URL('.', import.meta.url));
const commonLibraries = ['shared-types', 'observability'];
const scannerLibraries = ['repository-utils', 'scanner-sdk'];
const serviceWithQueue = ['database', 'queue'];
const agentLibraries = ['llm-client'];
const scopedImports = [
  [['dashboard', 'workload-identity-issuer'], []],
  [['api'], ['database', 'repository-utils']],
  [['memory-service', 'audit-service'], ['database']],
  [['orchestrator', 'remediation'], agentLibraries],
  [['repository-intelligence'], [...agentLibraries, 'repository-utils']],
  [['tool-gateway'], [...serviceWithQueue, 'repository-utils']],
  [['worker-dispatcher'], serviceWithQueue],
  [
    ['finding-processing'],
    ['finding-normalizer', 'risk-engine', 'scanner-sdk', ...serviceWithQueue],
  ],
  [['repository-checkout'], ['repository-utils']],
  [['sast', 'sca', 'secrets', 'api-security', 'container', 'iac', 'ai-security'], scannerLibraries],
].flatMap(([scopes, libraries]) =>
  scopes.map((scope) => ({
    sourceTag: `scope:${scope}`,
    onlyDependOnLibsWithTags: [...commonLibraries, ...libraries].map((name) => `scope:${name}`),
  })),
);

const databaseAndQueuePackages = [
  'mongodb',
  'mongodb/**',
  'mongoose',
  'mongoose/**',
  'redis',
  'redis/**',
  'ioredis',
  'ioredis/**',
  'bullmq',
  'bullmq/**',
];
const backendPackages = [
  ...databaseAndQueuePackages,
  'express',
  'express/**',
  'pino',
  'pino/**',
  'pino-http',
  'pino-http/**',
  'dotenv',
  'dotenv/**',
  'cors',
  'cors/**',
  'helmet',
  'helmet/**',
  'express-rate-limit',
  'express-rate-limit/**',
  '@kubernetes/client-node',
  '@kubernetes/client-node/**',
  'ollama',
  'ollama/**',
];

const deepLibraryImport = {
  group: ['@vio/*/*'],
  message: 'Import from the library public entry point, @vio/<library>.',
};

export default [
  ...nx.configs['flat/base'],
  ...nx.configs['flat/typescript'],
  ...nx.configs['flat/javascript'],
  { ignores: ['**/dist', '**/out-tsc', '**/coverage', '**/.nx', '**/.angular', '**/tmp'] },
  {
    files: ['**/*.{ts,tsx,cts,mts,js,jsx,cjs,mjs}'],
    rules: {
      'no-unreachable': 'error',
      'no-eval': ['error', { allowIndirect: false }],
      'no-new-func': 'error',
    },
  },
  {
    basePath: workspaceRoot,
    files: ['{apps,libs,workers}/**/*.{ts,tsx,cts,mts}'],
    languageOptions: {
      parserOptions: {
        project: [
          'apps/*/tsconfig.spec.json',
          'apps/*/tsconfig.app.json',
          'libs/*/tsconfig.spec.json',
          'libs/*/tsconfig.lib.json',
          'workers/*/tsconfig.spec.json',
          'workers/*/tsconfig.app.json',
        ],
        tsconfigRootDir: workspaceRoot,
      },
    },
    rules: {
      '@typescript-eslint/no-unused-vars': ['error', { argsIgnorePattern: '^_' }],
      '@typescript-eslint/no-explicit-any': 'error',
      '@typescript-eslint/no-floating-promises': ['error', { ignoreVoid: false }],
      '@typescript-eslint/no-misused-promises': 'error',
      '@typescript-eslint/no-implied-eval': 'error',
      '@typescript-eslint/no-unsafe-assignment': 'error',
      '@typescript-eslint/no-unsafe-member-access': 'error',
      '@typescript-eslint/no-unsafe-call': 'error',
      '@typescript-eslint/no-unsafe-return': 'error',
      '@typescript-eslint/no-unsafe-argument': 'error',
    },
  },
  {
    files: ['**/*.{ts,tsx,cts,mts,js,jsx,cjs,mjs}'],
    rules: {
      'no-restricted-imports': ['error', { patterns: [deepLibraryImport] }],
      '@nx/enforce-module-boundaries': [
        'error',
        {
          enforceBuildableLibDependency: true,
          banTransitiveDependencies: true,
          checkNestedExternalImports: true,
          allow: ['^\\.\\./\\.\\./eslint\\.config\\.mjs$'],
          depConstraints: [
            { sourceTag: '*', onlyDependOnLibsWithTags: ['type:lib'] },
            {
              sourceTag: 'type:frontend',
              notDependOnLibsWithTags: ['platform:backend'],
              bannedExternalImports: backendPackages,
            },
            {
              sourceTag: 'type:worker',
              notDependOnLibsWithTags: ['scope:database', 'scope:queue'],
              bannedExternalImports: [
                ...databaseAndQueuePackages,
                '@kubernetes/client-node',
                '@kubernetes/client-node/**',
              ],
            },
            {
              sourceTag: '/^scope:(?!finding-processing$).+$/',
              notDependOnLibsWithTags: ['scope:finding-normalizer', 'scope:risk-engine'],
            },
            {
              sourceTag: 'type:lib',
              onlyDependOnLibsWithTags: ['scope:shared-types', 'scope:observability'],
            },
            {
              sourceTag: 'scope:shared-types',
              notDependOnLibsWithTags: ['type:lib'],
              allowedExternalImports: [],
            },
            {
              sourceTag: 'scope:observability',
              notDependOnLibsWithTags: ['type:lib'],
              allowedExternalImports: [],
            },
            ...scopedImports,
          ],
        },
      ],
    },
  },
  {
    basePath: workspaceRoot,
    files: ['apps/dashboard/**/*.{ts,tsx,cts,mts,js,jsx,cjs,mjs}'],
    rules: {
      'no-restricted-imports': [
        'error',
        {
          paths: builtinModules.filter((name) => !name.startsWith('node:')),
          patterns: [
            deepLibraryImport,
            { group: ['node:*'], message: 'Use browser-compatible APIs.' },
          ],
        },
      ],
    },
  },
  {
    basePath: workspaceRoot,
    files: ['libs/{shared-types,observability}/src/**/*.{ts,tsx,cts,mts,js,jsx,cjs,mjs}'],
    rules: {
      'no-restricted-imports': [
        'error',
        {
          patterns: [{ regex: '^(?!\\.{1,2}/)', message: 'This library is dependency-free.' }],
        },
      ],
    },
  },
  prettier,
];
