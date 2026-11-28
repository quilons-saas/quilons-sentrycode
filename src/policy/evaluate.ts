import type {
  AppliedFinding,
  EffectivePolicy,
  Finding,
  PolicyContext,
  PolicyResult,
  ScannerResult,
  Severity,
  SentryCodeConfig,
  Waiver
} from '../core/types.js';
import { findApplicableWaiver } from './waivers.js';

const severities: Severity[] = ['info', 'low', 'medium', 'high', 'critical'];

export function evaluatePolicy(
  config: SentryCodeConfig,
  scannerResults: ScannerResult[],
  waivers: Waiver[],
  now: Date,
  effectivePolicy?: EffectivePolicy,
  context?: PolicyContext
): PolicyResult {
  const policy = effectivePolicy ?? {
    sourceDocuments: [],
    failOn: config.policy.failOn,
    warnOn: config.policy.warnOn,
    requiredScanners: config.policy.requiredScanners,
    scannerFailureModes: config.policy.scannerFailureModes,
    lockedFields: [],
    fingerprint: 'config-only'
  };
  const policyContext: PolicyContext = context ?? { repository: 'unknown' };
  const audit: PolicyResult['audit'] = [{
    event: 'policy.resolved',
    at: now.toISOString(),
    policyFingerprint: policy.fingerprint,
    policySources: policy.sourceDocuments.map((item) => `${item.id}@${item.version}`)
  }];

  const presentScanners = new Set(scannerResults.filter((result) => (result.status ?? 'success') !== 'skipped').map((result) => result.scanner));
  const missing = policy.requiredScanners.filter((id) => !presentScanners.has(id));
  const reasons: string[] = [];
  let forcedDecision: 'FAIL' | 'WARN' | undefined;

  if (missing.length) {
    forcedDecision = 'FAIL';
    reasons.push(`Required scanner(s) did not run: ${missing.join(', ')}`);
  }

  for (const result of scannerResults) {
    if ((result.status ?? 'success') !== 'failed') continue;
    const mode = policy.scannerFailureModes[result.scanner] ?? (policy.requiredScanners.includes(result.scanner) ? 'fail' : 'warn');
    // Required unqualified external evidence cannot be waived into a clean result.
    if ((result.scanner === 'external-sast' || (config.execution.runner.enabled && Boolean(config.execution.runner.profiles[result.scanner]))) && policy.requiredScanners.includes(result.scanner) && mode === 'ignore') {
      forcedDecision = 'FAIL';
      reasons.push(`Required ${result.scanner} execution lacks qualified evidence`);
    } else if (mode === 'fail') {
      forcedDecision = 'FAIL';
      reasons.push(`Scanner ${result.scanner} failed closed: ${result.error ?? 'unknown scanner error'}`);
    } else if (mode === 'warn' && forcedDecision !== 'FAIL') {
      forcedDecision = 'WARN';
      reasons.push(`Scanner ${result.scanner} failed but policy permits warning: ${result.error ?? 'unknown scanner error'}`);
    }
  }

  // Legacy dependency matching is supplemental: a known dependency inventory must
  // not produce a clean decision without subject-matched, governed Syft/Grype evidence.
  // Known manifest/lock inputs also require governed assessment when native parsing resolves no components.
  if (config.vulnerabilities.enabled) {
    const knownInventories = scannerResults
      .filter((result) => result.scanner === 'dependencies')
      .flatMap((result) => result.evidence)
      .filter((item) => item.scanner === 'dependencies' && item.type === 'dependency.check' &&
        typeof item.metadata.componentCount === 'number' &&
        (item.metadata.componentCount > 0 || (typeof item.metadata.dependencyInputCount === 'number' && item.metadata.dependencyInputCount > 0)));
    const qualifiedEvidence = scannerResults
      .filter((result) => result.scanner === 'supply-chain' && (result.status ?? 'success') === 'success')
      .flatMap((result) => result.evidence)
      .filter((item) => {
        const m = item.metadata;
        if (item.scanner !== 'supply-chain' || item.type !== 'supply-chain.scan' ||
            m.provider !== 'syft-grype' || m.coverageComplete !== true ||
            typeof m.componentCount !== 'number' || !Number.isSafeInteger(m.componentCount) || m.componentCount < 0 ||
            typeof m.intelligenceSha256 !== 'string' || !/^[a-f0-9]{64}$/i.test(m.intelligenceSha256) ||
            typeof m.intelligenceBuiltAt !== 'string' || typeof m.intelligenceImportedAt !== 'string' ||
            typeof m.intelligenceMaxAgeHours !== 'number' || !Number.isFinite(m.intelligenceMaxAgeHours) || m.intelligenceMaxAgeHours <= 0) return false;
        const builtAt = Date.parse(m.intelligenceBuiltAt);
        const importedAt = Date.parse(m.intelligenceImportedAt);
        const nowMs = now.getTime();
        return Number.isFinite(builtAt) && Number.isFinite(importedAt) && importedAt >= builtAt &&
          builtAt <= nowMs + 5 * 60_000 && importedAt <= nowMs + 5 * 60_000 &&
          (nowMs - builtAt) / 3_600_000 <= m.intelligenceMaxAgeHours;
      });
    const missingQualifiedEvidence = knownInventories.some((inventory) =>
      !qualifiedEvidence.some((item) => item.repository === inventory.repository &&
        item.commitSha !== null && item.commitSha === inventory.commitSha && item.branch === inventory.branch &&
        typeof item.metadata.componentCount === 'number' && typeof inventory.metadata.componentCount === 'number' &&
        item.metadata.componentCount >= inventory.metadata.componentCount));
    const managedRequired = policy.requiredScanners.includes('supply-chain') ||
      (config.execution.runner.enabled && Boolean(config.execution.runner.profiles['supply-chain']));
    const missingRequiredCoverage = managedRequired && !qualifiedEvidence.some(item =>
      item.commitSha !== null && (!context || item.repository === context.repository));
    if (missingQualifiedEvidence || missingRequiredCoverage) {
      // An ignore policy cannot convert unavailable vulnerability coverage into PASS.
      const mode = policy.scannerFailureModes['supply-chain'];
      if (mode === 'warn') {
        if (forcedDecision !== 'FAIL') forcedDecision = 'WARN';
      } else {
        forcedDecision = 'FAIL';
      }
      reasons.push(missingQualifiedEvidence
        ? 'Known dependencies lack qualified, subject-matched Syft/Grype vulnerability intelligence and complete inventory coverage'
        : 'Required supply-chain scanner lacks qualified Syft/Grype intelligence and complete coverage');
    }
  }

  const applied: AppliedFinding[] = scannerResults
    .flatMap((result) => result.findings)
    .map((finding) => {
      const waiver = findApplicableWaiver({
        finding,
        waivers,
        config,
        context: policyContext,
        now,
        audit
      });
      return waiver ? { finding, waived: true, waiverId: waiver.id } : { finding, waived: false };
    });

  const counts = Object.fromEntries(
    severities.map((severity) => [
      severity,
      applied.filter((item) => !item.waived && item.finding.severity === severity).length
    ])
  ) as Record<Severity, number>;
  const blocking = applied.filter((item) => !item.waived && policy.failOn.includes(item.finding.severity));
  const warnings = applied.filter((item) => !item.waived && policy.warnOn.includes(item.finding.severity));

  let decision: PolicyResult['decision'] = blocking.length ? 'FAIL' : warnings.length ? 'WARN' : 'PASS';
  if (forcedDecision === 'FAIL') decision = 'FAIL';
  else if (forcedDecision === 'WARN' && decision === 'PASS') decision = 'WARN';

  if (blocking.length) reasons.push(`${blocking.length} unwaived finding(s) violate blocking policy`);
  else if (warnings.length) reasons.push(`${warnings.length} warning finding(s)`);
  else if (!reasons.length) reasons.push('No unwaived findings violate policy');

  return {
    decision,
    findings: applied,
    counts,
    waivedCount: applied.filter((item) => item.waived).length,
    reasons,
    effectivePolicy: policy,
    audit
  };
}
