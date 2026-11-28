/**
 * Slice 1: governed analyzer adapter contract. No change to existing scanner IDs,
 * ScannerPlugin/ScannerResult envelopes or legacy generic SARIF importer.
 * The runner profile supplies source isolation and authoritative tool execution.
 */
import { immutableImageDigest } from '../../execution/contracts.js';

export interface GovernedAnalyzerDescriptor {
  /** Stable SentryCode scanner ID, separately configured in execution.runner.profiles. */
  id: string;
  version: string;
  /** Immutable OCI image ref, independently reviewed for proprietary redistribution. */
  imageRef: string;
  /** Exact step identity in its governed runner profile. */
  stepId: string;
  /** Exact, newly produced SARIF 2.1.0 artifact path. */
  output: string;
  /** Exact native SARIF driver name. */
  toolName: string;
  /** Engine-specific success/findings codes. Other exits are failures. */
  acceptedExitCodes: readonly number[];
  /** Operator-reviewed input applicability; exclusions must not hide these files. */
  applicableFileGlobs: readonly string[];
}

function nonempty(value: unknown, field: string): asserts value is string {
  if (typeof value !== 'string' || !value.trim() || value.includes('\0')) {
    throw new Error(`Managed analyzer ${field} must be nonempty`);
  }
}

export function validateGovernedAnalyzerDescriptor(descriptor: GovernedAnalyzerDescriptor): GovernedAnalyzerDescriptor {
  for (const field of ['id', 'version', 'stepId', 'output', 'toolName'] as const) nonempty(descriptor[field], field);
  if (!/^[a-z][a-z0-9-]{0,63}$/.test(descriptor.id) || !/^[a-z][a-z0-9-]{0,63}$/.test(descriptor.stepId)) {
    throw new Error('Managed analyzer id/stepId must be safe identifiers');
  }
  if (!immutableImageDigest(descriptor.imageRef)) throw new Error('Managed analyzer requires a pinned immutable image digest');
  const out = descriptor.output.replaceAll('\\', '/');
  if (out !== descriptor.output || !/^[A-Za-z0-9_./-]+$/.test(out) || out.startsWith('/') || out.split('/').some((part) => part === '.' || part === '..' || part === '')) {
    throw new Error('Managed analyzer output must be a safe relative artifact path');
  }
  if (!Array.isArray(descriptor.acceptedExitCodes) || descriptor.acceptedExitCodes.length === 0 ||
      descriptor.acceptedExitCodes.some((code) => !Number.isInteger(code) || code < 0 || code > 255) ||
      new Set(descriptor.acceptedExitCodes).size !== descriptor.acceptedExitCodes.length) {
    throw new Error('Managed analyzer requires explicit distinct per-engine accepted exit codes');
  }
  if (!Array.isArray(descriptor.applicableFileGlobs) || !descriptor.applicableFileGlobs.length ||
      descriptor.applicableFileGlobs.some(glob => typeof glob !== 'string' || !glob.trim() || glob.includes('\\') || glob.startsWith('/') || glob.includes('\0') || glob.split('/').includes('..'))) {
    throw new Error('Managed analyzer requires explicit safe applicability globs');
  }
  return Object.freeze({ ...descriptor, acceptedExitCodes: Object.freeze([...descriptor.acceptedExitCodes]), applicableFileGlobs: Object.freeze([...descriptor.applicableFileGlobs]) });
}
