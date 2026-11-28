import { SCHEMA_VERSION, type Finding, type Severity } from '../../core/types.js';
import { matchesAny } from '../../utils/glob.js';
import { stableId } from '../../utils/hash.js';

function record(value: unknown, label: string): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(`Managed SARIF ${label} must be an object`);
  return value as Record<string, unknown>;
}
function string(value: unknown, label: string): string {
  if (typeof value !== 'string' || !value.trim()) throw new Error(`Managed SARIF ${label} is missing`);
  return value;
}
function pathFromSarif(value: unknown): string {
  const uri = string(value, 'location uri');
  if (uri.includes('\\') || /^(?:[a-z][a-z0-9+.-]*:|\/)/i.test(uri) || uri.startsWith('//') || uri.includes('?') || uri.includes('#')) {
    throw new Error('Managed SARIF location must be a relative repository path');
  }
  let decoded: string;
  try { decoded = decodeURIComponent(uri); } catch { throw new Error('Managed SARIF location is not valid URI encoding'); }
  if (decoded.includes('\\') || decoded.includes('\0') || /[\x00-\x1f\x7f]/.test(decoded) ||
      decoded.startsWith('/') || /^[a-z]:/i.test(decoded) || decoded.split('/').some((part) => part === '..' || part === '.' || !part) || decoded.includes('%')) {
    throw new Error('Managed SARIF location is unsafe');
  }
  return decoded;
}
function severity(result: Record<string, unknown>): { normalized: Severity; native: string } {
  const level = string(result.level, 'result.level');
  const native = level.toLowerCase();
  if (!['error', 'warning', 'note', 'none'].includes(native)) {
    throw new Error(`Managed SARIF unsupported native severity: ${native}`);
  }
  const properties = result.properties && typeof result.properties === 'object' && !Array.isArray(result.properties)
    ? result.properties as Record<string, unknown> : {};
  const score = properties.securitySeverity;
  if (score !== undefined) {
    const numeric = typeof score === 'number' || typeof score === 'string' ? Number(score) : NaN;
    if (!Number.isFinite(numeric) || numeric < 0 || numeric > 10) throw new Error('Managed SARIF invalid securitySeverity');
    if (numeric >= 9) return { normalized: 'critical', native };
    if (numeric >= 7) return { normalized: 'high', native };
    if (numeric >= 4) return { normalized: 'medium', native };
    if (numeric > 0) return { normalized: 'low', native };
    return { normalized: 'info', native };
  }
  switch (native) {
    case 'error': return { normalized: 'high', native };
    case 'warning': return { normalized: 'medium', native };
    case 'note': return { normalized: 'low', native };
    case 'none': return { normalized: 'info', native };
    default: throw new Error(`Managed SARIF unsupported native severity: ${native}`);
  }
}

/** Reconcile the runner's file accounting against independently acquired inputs. */
export function managedCoverageFromSarif(raw: unknown, inputPaths: readonly string[], applicableGlobs: readonly string[]): {
  analyzedFiles: number; excludedFiles: number; analyzedProjects: number; discoveredFiles: number;
  unsupportedFiles: number; skippedFiles: number; complete: boolean; analyzedPaths: ReadonlySet<string>;
} {
  const doc = record(raw, 'document');
  if (!Array.isArray(doc.runs) || doc.runs.length !== 1) throw new Error('Managed SARIF coverage run missing');
  const run = record(doc.runs[0], 'coverage run');
  const props = record(run.properties, 'coverage properties');
  const value = (key: string): number => {
    const rawValue = props[key];
    if (!Number.isSafeInteger(rawValue) || Number(rawValue) < 0) throw new Error(`Managed SARIF invalid ${key}`);
    return Number(rawValue);
  };
  if (props.coverageState !== 'complete' && props.coverageState !== 'partial') throw new Error('Managed SARIF invalid coverage state');
  const analyzedFiles = value('analyzedFiles');
  const analyzedProjects = value('analyzedProjects');
  const excludedFiles = value('excludedFiles');
  if (props.coverageContract !== 'sentrycode.file-coverage.v1' || !Array.isArray(props.coverageFiles)) {
    throw new Error('Managed SARIF coverage incomplete: file accounting missing');
  }
  const inputs = new Set(inputPaths);
  if (inputs.size !== inputPaths.length) throw new Error('Managed SARIF coverage input identities are ambiguous');
  const seen = new Set<string>();
  const analyzedPaths = new Set<string>();
  let excluded = 0, unsupported = 0, skipped = 0;
  for (const rawEntry of props.coverageFiles) {
    const entry = record(rawEntry, 'file coverage entry');
    const path = pathFromSarif(entry.path);
    if (!inputs.has(path) || seen.has(path)) throw new Error('Managed SARIF coverage has duplicate or foreign file identity');
    seen.add(path);
    const applicable = matchesAny(path, [...applicableGlobs]);
    if (entry.state === 'analyzed') analyzedPaths.add(path);
    else {
      string(entry.reason, 'file coverage reason');
      if (entry.state === 'excluded') {
        if (applicable) throw new Error('Managed SARIF coverage incomplete: applicable file excluded');
        excluded++;
      } else if (entry.state === 'unsupported') unsupported++;
      else if (entry.state === 'skipped') skipped++;
      else throw new Error('Managed SARIF unknown file coverage state');
    }
  }
  if (seen.size !== inputs.size || analyzedFiles !== analyzedPaths.size || excludedFiles !== excluded) {
    throw new Error('Managed SARIF coverage incomplete: file accounting does not reconcile');
  }
  const applicablePaths = inputPaths.filter(path => matchesAny(path, [...applicableGlobs]));
  const complete = props.coverageState === 'complete' && analyzedProjects > 0 && applicablePaths.length > 0 &&
    applicablePaths.every(path => analyzedPaths.has(path)) && unsupported === 0 && skipped === 0;
  return { analyzedFiles, excludedFiles, analyzedProjects, discoveredFiles: inputs.size,
    unsupportedFiles: unsupported, skippedFiles: skipped, complete, analyzedPaths };
}

/** Reject ambiguous/partial documents: empty results are accepted only from a complete, bound tool run. */
export function managedFindingsFromSarif(args: {
  raw: unknown;
  scannerId: string;
  toolName: string;
  runId: string;
  commitSha: string | null;
  detectedAt: string;
}): Finding[] {
  const sarif = record(args.raw, 'document');
  if (sarif.version !== '2.1.0' || !Array.isArray(sarif.runs) || sarif.runs.length !== 1) {
    throw new Error('Managed SARIF must contain exactly one SARIF 2.1.0 run');
  }
  const run = record(sarif.runs[0], 'run');
  const tool = record(run.tool, 'tool');
  const driver = record(tool.driver, 'driver');
  if (driver.name !== args.toolName) throw new Error('Managed SARIF scanner identity mismatch');
  // These fields are written by the owned postprocessor/profile, never supplied by a customer report importer.
  const binding = record(run.properties, 'run properties');
  if (binding.sentrycodeRunId !== args.runId || binding.commitSha !== args.commitSha) {
    throw new Error('Managed SARIF run/revision binding mismatch');
  }
  if (!Array.isArray(run.results)) throw new Error('Managed SARIF missing results array');
  const output: Finding[] = [];
  for (const [index, raw] of run.results.entries()) {
    const result = record(raw, `result ${index}`);
    const ruleId = string(result.ruleId, `result ${index} ruleId`);
    const message = string(record(result.message, `result ${index} message`).text, `result ${index} message.text`);
    const level = severity(result);
    const source = Array.isArray(result.locations) ? result.locations : [];
    if (source.length > 1) throw new Error('Managed SARIF multi-location findings require an explicitly versioned mapping');
    const physical = source.length ? record(record(source[0], 'location').physicalLocation, 'physical location') : undefined;
    const artifact = physical ? record(physical.artifactLocation, 'artifact location') : undefined;
    const location = artifact ? pathFromSarif(artifact.uri) : undefined;
    const region = physical?.region ? record(physical.region, 'region') : undefined;
    const line = region?.startLine;
    const column = region?.startColumn;
    for (const [field, val] of [['line', line], ['column', column]] as const) {
      if (val !== undefined && (!Number.isSafeInteger(val) || Number(val) < 1)) throw new Error(`Managed SARIF invalid ${field}`);
    }
    const fingerprint = stableId('fp', `${args.scannerId}|${ruleId}|${location ?? ''}|${line ?? ''}|${message}`);
    const props = result.properties && typeof result.properties === 'object' && !Array.isArray(result.properties)
      ? result.properties as Record<string, unknown> : {};
    output.push({
      schemaVersion: SCHEMA_VERSION,
      id: stableId('finding', `${fingerprint}|${args.detectedAt}`),
      type: 'sast', scanner: args.scannerId, ruleId, title: `${args.toolName}: ${ruleId}`,
      description: message, severity: level.normalized, fingerprint, detectedAt: args.detectedAt,
      ...(location ? { location: { path: location, ...(typeof line === 'number' ? { line } : {}), ...(typeof column === 'number' ? { column } : {}) } } : {}),
      remediation: 'Review the original analyzer rule and apply a validated correction or governed waiver.',
      metadata: {
        tool: args.toolName, nativeSeverity: level.native,
        ...(props.securitySeverity !== undefined ? { nativeSecuritySeverity: String(props.securitySeverity) } : {}),
        ...(typeof props.confidence === 'string' ? { nativeConfidence: props.confidence } : {}),
        ...(typeof props.cwe === 'string' ? { cwe: props.cwe } : {}),
        runId: args.runId
      }
    });
  }
  // Keep duplicate observations visible rather than silently destroying provenance.
  return output;
}
