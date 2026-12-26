import type { Readable } from 'node:stream';
import { visitSnapshotArchive } from '@vio/repository-utils';
import type { ScanId, ScannerId, SnapshotReference } from '@vio/shared-types';
import { z } from 'zod';

const identifier = z.uuidv4().refine((id) => id === id.toLowerCase());
const snapshotContext = z.strictObject({
  scanId: identifier,
  commitSha: z
    .string()
    .length(40)
    .regex(/^[a-f0-9]+$/),
  artifactId: identifier,
  digest: z
    .string()
    .length(64)
    .regex(/^[a-f0-9]+$/),
  storedBytes: z.number().int().nonnegative(),
});

const textLimit = 128 * 1024;
const evidenceLimit = 10;
const decoder = new TextDecoder('utf-8', { fatal: true });

const languages = new Map(
  Object.entries({
    js: 'JavaScript',
    jsx: 'JavaScript',
    mjs: 'JavaScript',
    cjs: 'JavaScript',
    ts: 'TypeScript',
    tsx: 'TypeScript',
    mts: 'TypeScript',
    cts: 'TypeScript',
    py: 'Python',
    pyi: 'Python',
    java: 'Java',
    go: 'Go',
    rb: 'Ruby',
    rs: 'Rust',
    cs: 'C#',
    php: 'PHP',
    c: 'C',
    h: 'C/C++ header',
    cpp: 'C++',
    cc: 'C++',
    kt: 'Kotlin',
    kts: 'Kotlin',
    swift: 'Swift',
    sh: 'Shell',
  }),
);

const unsupportedLanguages = new Map(
  Object.entries({
    cob: 'COBOL',
    cbl: 'COBOL',
    f90: 'Fortran',
    f: 'Fortran',
    pas: 'Pascal',
    ada: 'Ada',
    adb: 'Ada',
    zig: 'Zig',
    ex: 'Elixir',
    exs: 'Elixir',
  }),
);

const ecosystems = new Map(
  Object.entries({
    'package.json': 'npm',
    'package-lock.json': 'npm',
    'npm-shrinkwrap.json': 'npm',
    'yarn.lock': 'npm',
    'pnpm-lock.yaml': 'npm',
    'bun.lock': 'npm',
    'bun.lockb': 'npm',
    'requirements.txt': 'PyPI',
    'pyproject.toml': 'PyPI',
    'poetry.lock': 'PyPI',
    'uv.lock': 'PyPI',
    Pipfile: 'PyPI',
    'Pipfile.lock': 'PyPI',
    'pom.xml': 'Maven',
    'build.gradle': 'Gradle',
    'build.gradle.kts': 'Gradle',
    'go.mod': 'Go',
    'go.sum': 'Go',
    'Cargo.toml': 'Cargo',
    'Cargo.lock': 'Cargo',
    Gemfile: 'RubyGems',
    'Gemfile.lock': 'RubyGems',
    'composer.json': 'Packagist',
    'composer.lock': 'Packagist',
    'packages.lock.json': 'NuGet',
    'packages.config': 'NuGet',
  }),
);

const aiPackages = new Map(
  Object.entries({
    langchain: 'LangChain',
    '@langchain/core': 'LangChain',
    '@langchain/langgraph': 'LangGraph',
    langgraph: 'LangGraph',
    llamaindex: 'LlamaIndex',
    'llama-index': 'LlamaIndex',
    crewai: 'CrewAI',
    'openai-agents': 'OpenAI Agents SDK',
    '@openai/agents': 'OpenAI Agents SDK',
    'autogen-agentchat': 'AutoGen',
    '@modelcontextprotocol/sdk': 'MCP SDK',
    mcp: 'MCP SDK',
    openai: 'OpenAI SDK',
    '@anthropic-ai/sdk': 'Anthropic SDK',
    anthropic: 'Anthropic SDK',
    '@qdrant/js-client-rest': 'Qdrant client',
    'qdrant-client': 'Qdrant client',
  }),
);

const kubeKinds = new Set([
  'Pod',
  'Deployment',
  'StatefulSet',
  'DaemonSet',
  'Job',
  'CronJob',
  'Service',
  'Ingress',
  'NetworkPolicy',
  'ConfigMap',
  'Secret',
  'ServiceAccount',
]);
const kubeVersions = new Set(['v1', 'apps/v1', 'batch/v1', 'networking.k8s.io/v1']);

type Evidence = {
  readonly name: string;
  readonly fileCount: number;
  readonly paths: readonly string[];
};
type Capability = {
  readonly action: Exclude<ScannerId, 'secrets'>;
  readonly signal: 'detected' | 'not-observed';
};

export interface IntelligenceReport extends SnapshotReference {
  readonly scanId: ScanId;
  readonly fileCount: number;
  readonly unclassifiedFileCount: number;
  readonly languages: readonly Evidence[];
  readonly ecosystems: readonly Evidence[];
  readonly apiSpecifications: readonly Evidence[];
  readonly infrastructure: readonly Evidence[];
  readonly aiFrameworks: readonly Evidence[];
  readonly unsupported: readonly Evidence[];
  readonly incompleteInspection: readonly Evidence[];
  readonly candidates: readonly Capability[];
  readonly limitations: readonly string[];
}

type Signals = Map<string, Set<string>>;

function add(signals: Signals, name: string, path: string) {
  const paths = signals.get(name) ?? new Set<string>();
  paths.add(path);
  signals.set(name, paths);
}

function evidence(signals: Signals): Evidence[] {
  return [...signals.keys()].sort().map((name) => {
    const paths = signals.get(name) ?? new Set<string>();
    return { name, fileCount: paths.size, paths: [...paths].sort().slice(0, evidenceLimit) };
  });
}

function object(value: unknown): Record<string, unknown> | undefined {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return undefined;
  return value as Record<string, unknown>;
}

function jsonObject(text: string) {
  const value: unknown = JSON.parse(text);
  return object(value);
}

function isOpenApi(value: unknown) {
  return typeof value === 'string' && /^3\.[0-9]+\.[0-9]+$/.test(value);
}

function readText(bytes: Buffer, path: string, incomplete: Signals) {
  if (bytes.length > textLimit) {
    add(incomplete, 'content-size-limit', path);
    return undefined;
  }
  try {
    const text = decoder.decode(bytes);
    if (text.includes('\0')) throw new Error();
    return text;
  } catch {
    add(incomplete, 'non-text-or-invalid-utf8', path);
    return undefined;
  }
}

function inspectManifest(
  text: string,
  name: string,
  path: string,
  ai: Signals,
  incomplete: Signals,
) {
  if (name === 'package.json') {
    try {
      const manifest = jsonObject(text);
      if (!manifest) throw new Error();
      for (const field of [
        'dependencies',
        'devDependencies',
        'peerDependencies',
        'optionalDependencies',
      ]) {
        const dependencies = object(manifest[field]);
        if (Object.hasOwn(manifest, field) && !dependencies)
          add(incomplete, 'unrecognized-dependencies', path);
        for (const [dependency, framework] of aiPackages) {
          if (
            dependencies &&
            Object.hasOwn(dependencies, dependency) &&
            typeof dependencies[dependency] === 'string'
          ) {
            add(ai, framework, path);
          }
        }
      }
    } catch {
      add(incomplete, 'invalid-json-object', path);
    }
    return;
  }
  for (const line of text.split(/\r?\n/)) {
    const nameMatch = /^\s*([a-zA-Z0-9_-]+)\s*(?=[[<>=!~;@#]|$)/.exec(line);
    const dependency = nameMatch?.[1].toLowerCase().replace(/_/g, '-');
    const framework = dependency && aiPackages.get(dependency);
    if (framework) add(ai, framework, path);
  }
}

function inspectConfiguration(
  text: string,
  extension: string,
  path: string,
  api: Signals,
  infra: Signals,
  incomplete: Signals,
) {
  function inspect(fields: Record<string, unknown>) {
    if (isOpenApi(fields['openapi'])) add(api, 'OpenAPI 3', path);
    if (fields['swagger'] === '2.0') add(api, 'Swagger 2', path);
    if (
      typeof fields['apiVersion'] === 'string' &&
      kubeVersions.has(fields['apiVersion']) &&
      typeof fields['kind'] === 'string' &&
      kubeKinds.has(fields['kind'])
    ) {
      add(infra, 'Kubernetes', path);
    }
  }
  try {
    if (extension === 'json') {
      const fields = jsonObject(text);
      if (!fields) throw new Error();
      inspect(fields);
      return;
    }
    // Read only simple root scalar markers. Never interpret YAML tags, aliases or refs.
    const keys = new Set(['openapi', 'swagger', 'apiVersion', 'kind']);
    let fields: Record<string, unknown> = {};
    let ambiguous = false;
    for (const line of text.split(/\r?\n/)) {
      if (/^(?:---|\.\.\.)(?:\s|$)/.test(line)) {
        if (!ambiguous) inspect(fields);
        fields = {};
        ambiguous = false;
        continue;
      }
      const key = /^([a-zA-Z]+):/.exec(line)?.[1];
      if (!key || !keys.has(key)) continue;
      const match =
        /^[a-zA-Z]+:[ \t]+(?:"([\w./-]+)"|'([\w./-]+)'|([\w./-]+))(?:[ \t]+#.*)?[ \t]*$/.exec(line);
      if (Object.hasOwn(fields, key) || !match) {
        ambiguous = true;
        add(incomplete, 'ambiguous-yaml-marker', path);
      }
      fields[key] = match?.[1] ?? match?.[2] ?? match?.[3];
    }
    if (!ambiguous) inspect(fields);
  } catch {
    add(incomplete, 'invalid-json-object', path);
  }
}

/** Offline inventory. The caller supplies trusted fixture metadata outside the archive. */
export async function inventoryFixture(
  source: Readable,
  context: unknown,
): Promise<IntelligenceReport> {
  const parsed = snapshotContext.safeParse(context);
  if (!parsed.success) throw new Error('INVALID_SNAPSHOT_CONTEXT');
  const { scanId, commitSha, artifactId, digest, storedBytes } = parsed.data;
  const sourceLanguages: Signals = new Map();
  const dependencies: Signals = new Map();
  const api: Signals = new Map();
  const infrastructure: Signals = new Map();
  const ai: Signals = new Map();
  const unsupported: Signals = new Map();
  const incomplete: Signals = new Map();
  let unclassifiedFileCount = 0;

  const { fileCount } = await visitSnapshotArchive(
    source,
    { digest, storedBytes },
    (path, bytes) => {
      const name = path.split('/').at(-1) ?? '';
      const extension = name.includes('.')
        ? name.slice(name.lastIndexOf('.') + 1).toLowerCase()
        : '';
      const language = languages.get(extension);
      const unsupportedLanguage = unsupportedLanguages.get(extension);
      const ecosystem = ecosystems.get(name) ?? (extension === 'csproj' ? 'NuGet' : undefined);
      const terraform = extension === 'tf' || name.endsWith('.tf.json');
      const docker = /^(?:Dockerfile|Containerfile)(?:\.[a-zA-Z0-9_-]+)?$/.test(name);
      const compose = /^(?:docker-)?compose\.ya?ml$/.test(name);
      if (language) add(sourceLanguages, language, path);
      if (unsupportedLanguage) add(unsupported, unsupportedLanguage, path);
      if (ecosystem) add(dependencies, ecosystem, path);
      if (terraform) add(infrastructure, 'Terraform', path);
      if (docker) add(infrastructure, 'Container build file', path);
      if (compose) add(infrastructure, 'Compose', path);
      if (extension === 'tfvars' || name.endsWith('.tfvars.json'))
        add(unsupported, 'Terraform variable file', path);
      if (name === 'Chart.yaml') add(unsupported, 'Helm chart rendering', path);
      if (name === 'kustomization.yaml' || name === 'kustomization.yml')
        add(unsupported, 'Kustomize rendering', path);

      const inspectDependencies = name === 'package.json' || name === 'requirements.txt';
      const inspectConfig =
        extension === 'yaml' ||
        extension === 'yml' ||
        (extension === 'json' && !ecosystem && !terraform);
      if (inspectDependencies || inspectConfig) {
        const content = readText(bytes, path, incomplete);
        if (content !== undefined) {
          if (inspectDependencies) inspectManifest(content, name, path, ai, incomplete);
          else inspectConfiguration(content, extension, path, api, infrastructure, incomplete);
        }
      }
      if (
        !language &&
        !ecosystem &&
        !unsupportedLanguage &&
        !terraform &&
        !docker &&
        !compose &&
        ![api, infrastructure, unsupported].some((signals) =>
          [...signals.values()].some((paths) => paths.has(path)),
        )
      ) {
        unclassifiedFileCount++;
      }
    },
  );

  const candidate = (action: Capability['action'], found: boolean): Capability => ({
    action,
    signal: found ? 'detected' : 'not-observed',
  });
  return {
    scanId,
    commitSha,
    artifactId,
    fileCount,
    unclassifiedFileCount,
    languages: evidence(sourceLanguages),
    ecosystems: evidence(dependencies),
    apiSpecifications: evidence(api),
    infrastructure: evidence(infrastructure),
    aiFrameworks: evidence(ai),
    unsupported: evidence(unsupported),
    incompleteInspection: evidence(incomplete),
    candidates: [
      candidate('sast', sourceLanguages.size > 0),
      candidate('sca', dependencies.size > 0),
      candidate('api-security', api.size > 0),
      candidate(
        'container',
        [...infrastructure.keys()].some((name) => name !== 'Terraform'),
      ),
      candidate('iac', infrastructure.has('Terraform')),
      candidate('ai-security', ai.size > 0),
    ],
    limitations: [
      'Signals are estimates. Missing evidence does not prove absence.',
      'Scanner support, applicability and authorization require independent checks.',
      'Only bounded UTF-8 JSON, simple YAML markers and direct dependency names are inspected.',
      'Source is never interpreted and references, templates and dependencies are never resolved.',
      'Evidence includes up to 10 sorted paths per signal. Counts cover all detected paths.',
    ],
  };
}
