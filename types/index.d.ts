/**
 * Type definitions for sentinel-lint 0.20.0.
 *
 * The package ships no JavaScript build step, so these declarations are the
 * contract for editor and TypeScript consumers. They are hand maintained and
 * checked against the runtime exports by tests/types.test.mjs.
 */

export type Severity = 'info' | 'warning' | 'error' | 'critical';
export type FailThreshold = Severity | 'off' | 'none';
export type ReporterName = 'terminal' | 'json' | 'sarif' | 'agent';
export type RuleScope = 'file' | 'repo';

export declare const VERSION: string;
export declare const SEVERITIES: readonly Severity[];
export declare const RULE_COUNT: number;
export declare const CONFIG_FILE: '.sentinelrc.json';
export declare const DEFAULT_CONFIG: Readonly<SentinelConfig>;
export declare const REPORTER_NAMES: readonly ReporterName[];
export declare const SARIF_SCHEMA: string;
export declare const SARIF_VERSION: '2.1.0';
export declare const JSON_REPORT_VERSION: number;

export interface ScannedFile {
  path: string;
  absolutePath: string;
  name: string;
  ext: string;
  size: number;
  text: string;
  /** Set when this file is a symbolic link: the path whose text it has. */
  linkTarget?: string;
  /** Set for UTF-16 or invalid UTF-8 input that cannot be fixed as UTF-8. */
  nonUtf8?: boolean;
}

export interface FindingRelatedLocation {
  file: string;
  line: number;
  column: number;
  message: string;
  endLine?: number;
  endColumn?: number;
  kind?: string;
}

export type RelatedEvidence = FindingRelatedLocation;

export interface Finding {
  ruleId: string;
  title: string;
  severity: Severity;
  category: string;
  cwe: string | null;
  docsUrl: string | null;
  fix: string | null;
  file: string | null;
  line: number;
  column: number;
  message: string;
  /** What decided the severity of this finding, for a rule that has two. */
  note?: string;
  /** True for the lower severity of a rule. Only a baseline looks at it, no report shows it. */
  lesser?: boolean;
  endLine?: number;
  endColumn?: number;
  related?: FindingRelatedLocation[];
  /** Set by --baseline: "unchanged" is a known finding. */
  baselineState?: 'unchanged' | 'new';
}

export interface StaleBaselineEntry {
  fingerprint: string;
  ruleId: string;
  file: string | null;
  count: number;
  matched: number;
}

export interface PartialFinding {
  file?: string;
  line?: number;
  column?: number;
  endLine?: number;
  endColumn?: number;
  message?: string;
  /** Shown below the message. It is not part of the fingerprint. */
  note?: string;
  /** Report this finding with the `lesserSeverity` of its rule. */
  lesser?: boolean;
  related?: FindingRelatedLocation[];
}

export type ReportArgument =
  | [partial: PartialFinding]
  | [line: number, column: number, message: string, extra?: Record<string, unknown>];

export interface FileRuleContext {
  path: string;
  file: ScannedFile;
  text: string;
  lines: string[];
  lineCount: number;
  root: string;
  config: Readonly<SentinelConfig>;
  files: ScannedFile[];
  paths: string[];
  read(filePath: string): string | null;
  report: (...args: ReportArgument) => void;
  diagnostic(code: string, message: string): void;
}

export interface RepoRuleContext {
  path: null;
  file: null;
  text: '';
  lines: never[];
  lineCount: 0;
  root: string;
  config: Readonly<SentinelConfig>;
  files: ScannedFile[];
  paths: string[];
  read(filePath: string): string | null;
  report: (...args: ReportArgument) => void;
  diagnostic(code: string, message: string): void;
}

export type RuleContext = FileRuleContext | RepoRuleContext;

export interface RuleDescriptor {
  id: string;
  title: string;
  severity: Severity;
  /** Severity of findings that set `lesser`. It must be below `severity`. */
  lesserSeverity?: Severity;
  category?: string;
  cwe?: string;
  owasp?: string[];
  docsUrl?: string;
  rationale?: string;
  fix?: string;
  appliesTo?: string[];
  match?: (file: ScannedFile) => boolean;
  check: (ctx: RuleContext) => PartialFinding[] | void;
  scope?: RuleScope;
}

export interface Rule {
  readonly id: string;
  readonly title: string;
  readonly severity: Severity;
  readonly lesserSeverity?: Severity;
  readonly category: string;
  readonly scope: RuleScope;
  readonly cwe: string | null;
  readonly owasp: readonly string[];
  readonly docsUrl: string | null;
  readonly rationale: string;
  readonly fix: string | null;
  readonly appliesTo: readonly string[];
  readonly match: ((file: ScannedFile) => boolean) | null;
  readonly check: (ctx: RuleContext) => PartialFinding[] | void;
}

export interface SentinelConfig {
  failOn: FailThreshold;
  include: string[];
  exclude: string[];
  rules: Record<string, Severity | 'off'>;
  plugins: string[];
  trustedActions: string[];
  trustedNonRootImages: string[];
  trustedArtifactOnlyScratchStages: string[];
  trustedActionsLockEnforcement: boolean;
  /** Report dangerous calls in tests, fixtures and benchmarks with a lower severity. Default true. */
  lowerTestFindings: boolean;
  maxFileSize: number;
  maxFiles: number;
}

export interface RawConfig {
  $schema?: string;
  failOn?: FailThreshold;
  include?: string[];
  exclude?: string[];
  rules?: Record<string, Severity | 'off'>;
  plugins?: string[];
  trustedActions?: string[];
  trustedNonRootImages?: string[];
  trustedArtifactOnlyScratchStages?: string[];
  trustedActionsLockEnforcement?: boolean;
  lowerTestFindings?: boolean;
  maxFileSize?: number;
  maxFiles?: number;
}

export interface ConfigResult {
  config: SentinelConfig;
  path: string | null;
  configDir: string;
  warnings: string[];
}

export interface Diagnostic {
  code: string;
  message: string;
  ruleId?: string;
}

export interface WalkDiagnostic extends Diagnostic {
  /** True when a file or directory that belongs to the scan was not read. */
  incomplete?: boolean;
}

export interface WalkStats {
  directoriesVisited: number;
  filesVisited: number;
  filesScanned: number;
  binarySkipped: number;
  unreadableSkipped: number;
  tooLargeSkipped: number;
  symlinkSkipped: number;
  ignoredSkipped: number;
  limitReached: boolean;
}

export interface WalkResult {
  root: string;
  rootType: 'file' | 'directory';
  files: ScannedFile[];
  diagnostics: WalkDiagnostic[];
  stats: WalkStats;
}

export interface ScanStats extends WalkStats {
  suppressed: number;
  ruleErrors: number;
}

export interface ScanSummary {
  filesScanned: number;
  findings: number;
  suppressed: number;
  ruleErrors: number;
  diagnostics: number;
  complete: boolean;
  bySeverity: Record<Severity, number>;
  durationMs: number;
  /** Present only with --changed: total findings left out, including repository-wide findings. */
  omittedUnchanged?: number;
  /** How many of those are about the whole repository, not about one file. */
  omittedRepository?: number;
}

export interface ScanResult {
  root: string;
  files: ScannedFile[];
  findings: Finding[];
  diagnostics: Diagnostic[];
  diagnosticsTruncated: number;
  /** False when a finding may be missing because something was not checked. */
  complete: boolean;
  /** The first 100 reasons why the scan is incomplete. */
  incomplete: Diagnostic[];
  stats: ScanStats;
  summary: ScanSummary;
  rules: Rule[];
  /** Present only when a baseline was applied. */
  baseline?: { known: number; new: number; stale: StaleBaselineEntry[] };
}

export interface ScanOptions {
  root?: string;
  config?: Partial<SentinelConfig>;
  rules?: readonly Rule[];
  /** The root is a checked real path. It is refused when a link leads elsewhere by now. */
  pinned?: boolean;
  /** Most findings of the whole scan. The option --max-findings of the command line only caps what is printed. */
  findingLimit?: number;
}

export interface FixedFinding {
  file: string;
  line: number;
  column: number;
  /** The env variable that now holds the expression. */
  name: string;
}

export interface SkippedFinding {
  file: string;
  line: number;
  column: number;
  reason: string;
}

export interface FileFix {
  path: string;
  absolutePath: string;
  before: string;
  after: string;
  edits: { start: number; end: number; text: string }[];
  fixed: FixedFinding[];
}

export interface FixPlan {
  files: FileFix[];
  fixed: FixedFinding[];
  skipped: SkippedFinding[];
}

/** Plan the edits for the actions/script-injection findings of a scan. Writes nothing. */
export declare function planFixes(result: ScanResult, options?: { maxFileSize?: number }): FixPlan;
/** Write a plan. Files that cannot be written safely move to the skipped list. */
export declare function applyFixes(root: string, plan: FixPlan): Promise<FixPlan>;
export declare function formatFixDiff(files: readonly FileFix[]): string;
export declare function formatFixSummary(plan: FixPlan, options?: { dryRun?: boolean; quiet?: boolean }): string;

export interface LoadConfigOptions {
  root?: string;
  configPath?: string;
  cwd?: string;
}

export interface IgnoreStore {
  all: boolean;
  rules: Set<string>;
}

export interface IgnoreMap {
  fileAll: boolean;
  fileRules: Set<string>;
  lineMap: Map<number, IgnoreStore>;
  /** Lines with a marker whose text names no rule id. It suppresses nothing. */
  unreadLines: number[];
  isFileIgnored(ruleId?: string): boolean;
  isSuppressed(line: number, ruleId: string): boolean;
}

export interface SarifLocation {
  id?: number;
  physicalLocation: {
    artifactLocation: { uri: string; uriBaseId?: string };
    region?: {
      startLine?: number;
      startColumn?: number;
      endLine?: number;
      endColumn?: number;
    };
  };
  message?: { text: string };
  properties?: Record<string, unknown>;
}

export interface SarifResult {
  ruleId: string;
  ruleIndex?: number;
  level: 'error' | 'warning' | 'note';
  message: { text: string };
  locations: SarifLocation[];
  partialFingerprints: Record<string, string>;
  baselineState?: 'unchanged' | 'new';
  properties?: Record<string, unknown>;
  relatedLocations?: SarifLocation[];
}

export interface TerminalOptions {
  color?: boolean;
  version?: string;
  maxFindings?: number;
  quiet?: boolean;
  configPath?: string;
  /** Size of the terminal, when the report goes to one. */
  screen?: { rows?: number; columns?: number };
  /** The command to name below a report that fills more than one screen. */
  next?: { text: string; command: string } | null;
  /** owner/name of the scanned repository on github.com, when it is known. */
  repository?: string;
}

export interface JsonOptions {
  version?: string;
}

export interface SarifOptions {
  version?: string;
  informationUri?: string;
}

export interface SarifLog {
  $schema: string;
  version: '2.1.0';
  runs: SarifRun[];
}

export interface SarifRun {
  tool: {
    driver: {
      name: string;
      version: string;
      informationUri: string;
      rules: Record<string, unknown>[];
    };
  };
  invocations: Record<string, unknown>[];
  results: SarifResult[];
  properties: Record<string, unknown>;
}

export declare class RuleDefinitionError extends TypeError {
  name: 'RuleDefinitionError';
}

export declare class ConfigError extends Error {
  name: 'ConfigError';
}

export declare class PluginError extends Error {
  name: 'PluginError';
}

export declare class JsonDocumentError extends Error {
  name: 'JsonDocumentError';
  line: number;
  column: number;
}

export declare function defineRule(descriptor: RuleDescriptor): Rule;
export declare function severityRank(severity: Severity | string): number;
export declare function meetsThreshold(severity: Severity | string, threshold: FailThreshold): boolean;

export declare function loadConfig(options?: LoadConfigOptions): Promise<ConfigResult>;
export declare function validateConfig(raw: unknown): { config: SentinelConfig; warnings: string[] };

export declare function scan(options?: ScanOptions): Promise<ScanResult>;
export declare function resolveRules(
  rules: readonly Rule[],
  config?: Partial<SentinelConfig>,
): { rules: Rule[]; diagnostics: Diagnostic[] };

export declare function loadBuiltinRules(): readonly Rule[];
export declare const BUILTIN_RULES: readonly Rule[];
export declare function loadPluginRules(pluginPaths: string[], configDir: string): Promise<Rule[]>;

export declare function buildIgnoreMap(text: string): IgnoreMap;
export declare function hasIgnoreMarkers(text: string): boolean;

export declare function globToRegExp(pattern: string): RegExp;
export declare function matchesGlob(filePath: string, pattern: string): boolean;
export declare function matchesAnyGlob(filePath: string, patterns: Iterable<string>): boolean;
export declare function assertValidGlob(pattern: string): void;

export declare function walkRepository(
  root: string,
  options?: {
    maxFileSize?: number;
    maxFiles?: number;
    /** Bytes that the texts of all files may take in memory. */
    maxText?: number;
    maxDepth?: number;
    include?: string[];
    exclude?: string[];
    skipDirs?: string[];
  },
): Promise<WalkResult>;

export declare const DEFAULT_SKIP_DIRS: readonly string[];

export interface JsonNode {
  type: 'object' | 'array' | 'string' | 'number' | 'literal';
  line: number;
  column: number;
  value?: unknown;
  entries?: { key: string; keyLine: number; keyColumn: number; value: JsonNode }[];
  items?: JsonNode[];
}

export declare function parseJsonDocument(input: string, options?: { maxDepth?: number }): JsonNode;
export declare function jsonToValue(node: JsonNode): unknown;
export declare function getMember(objectNode: JsonNode | null, key: string): {
  key: string;
  keyLine: number;
  keyColumn: number;
  value: JsonNode;
} | null;
export declare function getMembers(objectNode: JsonNode | null, key: string): {
  key: string;
  keyLine: number;
  keyColumn: number;
  value: JsonNode;
}[];
export declare function getEntries(objectNode: JsonNode | null): {
  key: string;
  keyLine: number;
  keyColumn: number;
  value: JsonNode;
}[];
export declare function stringValue(node: JsonNode | null): string | null;
export declare function walkJson(node: JsonNode | null, visit: (node: JsonNode) => void): void;

export declare function formatReport(
  name: ReporterName,
  result: ScanResult,
  options?: TerminalOptions | JsonOptions | SarifOptions | AgentOptions,
): string;
export declare function formatTerminal(result: ScanResult, options?: TerminalOptions): string;
export declare function formatJson(result: ScanResult, options?: JsonOptions): string;
export declare function formatSarif(result: ScanResult, options?: SarifOptions): string;

export interface RecheckSpec {
  /** The scanner was started with npx, so the commands start with it too. */
  npx?: boolean;
  target?: string;
  changed?: string;
  failOn?: string;
  include?: string[];
  exclude?: string[];
  config?: string;
  baseline?: string;
  plugins?: string[];
}

export interface AgentOptions {
  version?: string;
  failOn?: string;
  /** Normalized scan options for the commands in the report, or false to omit them. */
  recheck?: RecheckSpec | false;
  /** How many of the findings --fix can repair, from planFixes(). */
  fixable?: number;
}

export declare function formatAgent(result: ScanResult, options?: AgentOptions): string;
export declare function recheckCommand(spec: RecheckSpec): string;

export declare class ChangedError extends Error {
  name: 'ChangedError';
}

export declare function changedFiles(target: string, ref?: string): Promise<Set<string>>;
export declare function filterChanged(result: ScanResult, paths: Set<string>): ScanResult;

export declare class ExplainError extends Error {
  name: 'ExplainError';
  suggestions: string[];
}

export declare function explainRule(id: string): Promise<string>;
export declare function closestRuleIds(id: string, known: string[], count?: number): string[];

/** A Node.js readable stream, such as `process.stdin`. Written out here so that `@types/node` is not needed. */
export interface InputStream extends AsyncIterable<string | Uint8Array> {
  destroy?(): unknown;
}

/** A Node.js writable stream, such as `process.stdout`. */
export interface OutputStream {
  write(chunk: string): boolean;
  on(event: string, listener: (...args: any[]) => void): unknown;
  once(event: string, listener: (...args: any[]) => void): unknown;
  removeListener(event: string, listener: (...args: any[]) => void): unknown;
}

export interface McpServeOptions {
  root: string;
  input: InputStream;
  output: OutputStream;
}

export declare function serveMcp(options: McpServeOptions): Promise<void>;
export declare function toJson(result: ScanResult, options?: JsonOptions): Record<string, unknown>;
export declare function toSarif(result: ScanResult, options?: SarifOptions): SarifLog;
export declare function supportsColor(
  stream?: { isTTY?: boolean },
  env?: Record<string, string | undefined>,
): boolean;

export interface CliIo {
  stdout?: OutputStream;
  stderr?: OutputStream;
  stdin?: InputStream;
  cwd?: string;
  /** Only the pin command reads it: GITHUB_API_URL, GITHUB_TOKEN and GH_TOKEN. */
  env?: Record<string, string | undefined>;
  /** Only the pin command calls it, like the global `fetch`, with a `URL` object. */
  fetch?: (url: any, init?: any) => Promise<any>;
}

export interface CliOptions {
  command: 'scan' | 'pin' | 'rules' | 'explain' | 'init' | 'mcp' | 'help' | 'version';
  target: string | null;
  format: ReporterName | null;
  output: string | null;
  config: string | null;
  failOn: FailThreshold | null;
  quiet: boolean;
  color: boolean | null;
  maxFindings: number | null;
  include: string[];
  exclude: string[];
  plugins: string[];
  baseline: string | null;
  writeBaseline: string | null;
  changed: string | null;
  force: boolean;
  fix: boolean;
  fixDryRun: boolean;
  write: boolean;
  branches: boolean;
  help: boolean;
  version: boolean;
}

export declare class UsageError extends Error {
  name: 'UsageError';
}

export declare const EXIT_CODES: Readonly<{
  ok: 0;
  findings: 1;
  usage: 2;
  internal: 3;
  incomplete: 4;
}>;

export declare function parseArgv(argv: string[]): CliOptions;
export declare function run(argv: string[], io?: CliIo): Promise<number>;
export declare function main(): Promise<void>;
