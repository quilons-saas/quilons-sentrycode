import type { ScannerContext, SentryCodeConfig } from '../core/types.js';
import { captureGitleaksInput } from './gitleaks-input.js';
import { GITLEAKS_WORKER } from '../scanners/managed/gitleaks.js';
import { BANDIT_WORKER } from './bandit-worker.js';
import { GOSEC_WORKER } from './gosec-worker.js';
import { ESLINT_WORKER } from './eslint-worker.js';
import { TRIVY_WORKER } from './trivy-worker.js';
import { SONDA_WORKER, sondaInputKind } from '../scanners/managed/sonda.js';
import { CLANG_WORKER } from './clang-worker.js';
import { clangInputKind, trivyInputWithoutClangDatabases } from './clang-input.js';
import { trivyInputKind } from '../scanners/managed/trivy.js';

// The actual controlled profile IDs are the sole defaults, never repository-provided commands.
const pinned = {
  gitleaks: GITLEAKS_WORKER.profileId,
  'gitleaks-history': GITLEAKS_WORKER.profileId,
  bandit: BANDIT_WORKER.profileId,
  gosec: GOSEC_WORKER.profileId,
  eslint: ESLINT_WORKER.profileId,
  trivy: TRIVY_WORKER.profileId
} as const;
export type GroupAId = keyof typeof pinned;
export const GROUP_A_IDS = Object.keys(pinned) as GroupAId[];
export interface GroupAPlan {
  config: SentryCodeConfig;
  required: GroupAId[];
  inputDigest?: string;
  error?: string;
  decisions: Array<{scanner: GroupAId; profileId: string; selected: boolean; reason: string; applicableFiles: number | null}>;
  trivyNonApplicableCompilationDatabases: ReturnType<typeof trivyInputWithoutClangDatabases>['excluded'];
  clang: {scanner:'clang';profileId:string;selected:boolean;reason:string;applicableFiles:number|null};
  sonda: {scanner:'sonda';profileId:string;selected:boolean;reason:string;applicableFiles:number|null};
  goModuleCount: number | null;
  goFilesWithoutModule: number | null;
}

/** Full selected snapshot, even for an incremental request. Manifest/build absence is not a reason to omit source. */
export async function planGroupA(context: ScannerContext): Promise<GroupAPlan | undefined> {
  const settings = context.config.execution.runner;
  if (!settings.enabled || settings.autoSelectGroupA !== true) return undefined;
  const config = structuredClone(context.config);
  const profiles = config.execution.runner.profiles;
  const required: GroupAId[] = [];
  const decisions: GroupAPlan['decisions'] = [];
  let inputDigest: string | undefined, error: string | undefined;
  let goModuleCount: number | null = null, goFilesWithoutModule: number | null = null;
  let clangCount: number | null = null;
  let sondaCount: number | null = null;
  let trivyNonApplicableCompilationDatabases: GroupAPlan['trivyNonApplicableCompilationDatabases']=[];
  let counts: Record<GroupAId, number> | undefined;
  try {
    const {input} = await captureGitleaksInput(context, false);
    inputDigest = input.digest;
    const paths = input.files.map(f => f.path);
    sondaCount=paths.filter(p=>sondaInputKind(p)!==undefined).length;
    clangCount=paths.filter(p=>clangInputKind(p)!==undefined).length;
    const goFiles = paths.filter(p => p.endsWith('.go'));
    const modules = new Set(paths.filter(p => p === 'go.mod' || p.endsWith('/go.mod')).map(p => p.slice(0, -'go.mod'.length)));
    goModuleCount = modules.size;
    goFilesWithoutModule = goFiles.filter(path => {
      let i = path.lastIndexOf('/');
      while (i >= 0) {
        if (modules.has(path.slice(0, i+1))) return false;
        i = path.lastIndexOf('/', i-1);
      }
      return !modules.has('');
    }).length;
    const trivyScope=trivyInputWithoutClangDatabases(input,clangCount>0||Boolean(settings.profiles.clang));
    trivyNonApplicableCompilationDatabases=trivyScope.excluded;
    counts = {
      gitleaks: paths.length,
      'gitleaks-history': paths.length, // Snapshot portion only; history is enumerated by the existing bounded history adapter.
      bandit: paths.filter(p => p.endsWith('.py')).length,
      gosec: goFiles.length,
      eslint: paths.filter(p => /\.(?:js|mjs|cjs|jsx|ts|tsx|mts|cts)$/.test(p)).length,
      trivy: trivyScope.input.files.filter(f=>trivyInputKind(f.path)!==undefined).length
    };
  } catch {
    // Never interpret an unavailable or incomplete inventory as no applicable files.
    error = 'Group A applicability inventory unavailable or incomplete';
  }
  for (const scanner of GROUP_A_IDS) {
    const explicit = Object.hasOwn(settings.profiles, scanner) && Boolean(settings.profiles[scanner]);
    const historyDisabled = scanner === 'gitleaks-history' && Object.hasOwn(settings.profiles, scanner) && settings.profiles[scanner] === '';
    const selected = !historyDisabled && (explicit || !counts || scanner === 'gitleaks' || scanner === 'gitleaks-history' || counts[scanner] > 0);
    if (selected) {
      profiles[scanner] = explicit ? settings.profiles[scanner]! : pinned[scanner];
      required.push(scanner);
    }
    decisions.push({scanner, profileId: selected ? profiles[scanner]! : pinned[scanner], selected,
      applicableFiles: counts?.[scanner] ?? null,
      reason: historyDisabled ? 'history explicitly disabled' : !counts ? 'inventory unavailable' : explicit ? 'explicit profile' : scanner === 'gitleaks' ? 'mandatory snapshot' : scanner === 'gitleaks-history' ? 'configured bounded history' : selected ? 'applicable selected input' : 'no applicable selected input'});
  }
  const explicitClang=Boolean(settings.profiles.clang);
  const selectedClang=explicitClang||clangCount===null||clangCount>0;
  if(selectedClang)profiles.clang=explicitClang?settings.profiles.clang!:CLANG_WORKER.profileId;
  const clang:GroupAPlan['clang']={scanner:'clang',profileId:selectedClang?profiles.clang!:CLANG_WORKER.profileId,selected:selectedClang,applicableFiles:clangCount,reason:clangCount===null?'inventory unavailable':explicitClang?'explicit profile':selectedClang?'applicable selected input':'no applicable selected input'};
  const explicitSonda=Boolean(settings.profiles.sonda);
  const selectedSonda=explicitSonda||sondaCount===null||sondaCount>0;
  if(selectedSonda)profiles.sonda=explicitSonda?settings.profiles.sonda!:SONDA_WORKER.profileId;
  const sonda:GroupAPlan['sonda']={scanner:'sonda',profileId:selectedSonda?profiles.sonda!:SONDA_WORKER.profileId,selected:selectedSonda,applicableFiles:sondaCount,reason:sondaCount===null?'inventory unavailable':explicitSonda?'explicit profile':selectedSonda?'applicable selected input':'no applicable selected input'};
  return {config, required, decisions,clang,sonda,trivyNonApplicableCompilationDatabases, goModuleCount, goFilesWithoutModule, ...(inputDigest !== undefined ? {inputDigest} : {}), ...(error ? {error} : {})};
}
