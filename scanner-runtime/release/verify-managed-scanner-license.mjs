/**
 * QUILONS scanner redistribution gate (L-01/L-07). No third-party dependency.
 * Technical completeness validator, NOT legal clearance. Never downloads files.
 * A proposed scanner must have independently reviewed exact-version terms.
 */
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { lstat, readFile, readdir, realpath } from 'node:fs/promises';
import { relative, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';

const PERMITTED = new Set(['MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'ISC']);
const HEX = /^[a-f\d]{64}$/i;
const SAFE_ID = /^[a-z0-9][a-z0-9._-]{0,127}$/;

function obj(value, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(`${label} must be an object`);
  return value;
}
function string(value, label) {
  if (typeof value !== 'string' || !value.trim() || /[\x00-\x1f\x7f]/.test(value)) throw new Error(`${label} must be nonempty text`);
  return value;
}
function sha(value, label) {
  if (typeof value !== 'string' || !HEX.test(value)) throw new Error(`${label} must be SHA-256`);
  return value.toLowerCase();
}
function safePath(value, label) {
  const candidate = string(value, label);
  if (candidate.includes('\\') || candidate.startsWith('/') || /^[a-z]:/i.test(candidate) || candidate.split('/').some(part => !part || part === '.' || part === '..') || /[%?#]/.test(candidate)) {
    throw new Error(`${label} is an unsafe file path`);
  }
  return candidate;
}
async function fileInside(directory, filename, label) {
  // Inspect every path component, not just the leaf: a junction/symlink directory
  // can redirect a seemingly regular file. Windows uses unprivileged directory
  // junctions in our tests because file symlinks usually require Developer Mode.
  const root = await realpath(directory);
  const segments = safePath(filename, label).split('/');
  let path = root;
  let st;
  for (const segment of segments) {
    path = resolve(path, segment);
    st = await lstat(path);
    if (st.isSymbolicLink()) throw new Error(`${label} is not a regular non-symlink file`);
  }
  if (!st.isFile()) throw new Error(`${label} is not a regular non-symlink file`);
  const canonical = await realpath(path);
  const rel = relative(root, canonical);
  if (!rel || rel === '..' || rel.startsWith(`..${sep}`)) throw new Error(`${label} escapes release directory`);
  if (st.size === 0 || st.size > 128 * 1024 * 1024) throw new Error(`${label} empty or oversized`);
  return canonical;
}
async function hashFile(path) {
  const stream = createReadStream(path);
  const digest = createHash('sha256');
  for await (const chunk of stream) digest.update(chunk);
  return digest.digest('hex');
}
function permittedLicense(component, label) {
  const declared = string(component.licenseExpression, `${label}.licenseExpression`);
  const selected = string(component.selectedLicense, `${label}.selectedLicense`);
  if (!PERMITTED.has(selected)) throw new Error(`${label} prohibited or unresolved redistribution license: ${selected}`);
  // No implicit clearance for WITH/AND, exceptions, ambiguous SPDX, or restrictive terms.
  if (declared === selected) return;
  const alternatives = declared.split(' OR ').map(part => part.trim());
  if (alternatives.length < 2 || alternatives.some(term => !PERMITTED.has(term)) || !alternatives.includes(selected) || new Set(alternatives).size !== alternatives.length) {
    throw new Error(`${label} has complex/unresolved license expression requiring separate review: ${declared}`);
  }
  if (component.dualLicenseSelectionReviewed !== true) throw new Error(`${label} missing reviewed dual-license selection`);
}

export async function verifyManagedScannerLicenseRelease(directory) {
  const root = await realpath(resolve(directory));
  const manifestFile = await fileInside(root, 'SCANNER_RELEASE_MANIFEST.json', 'scanner manifest');
  const componentsFile = await fileInside(root, 'THIRD_PARTY_COMPONENTS.json', 'component register');
  const noticesFile = await fileInside(root, 'THIRD_PARTY_NOTICES.txt', 'notices');
  const inventoryFile = await fileInside(root, 'DISTRIBUTION_SBOM.json', 'distribution inventory');
  const manifest = obj(JSON.parse(await readFile(manifestFile, 'utf8')), 'scanner manifest');
  const registry = obj(JSON.parse(await readFile(componentsFile, 'utf8')), 'component register');
  const inventory = obj(JSON.parse(await readFile(inventoryFile, 'utf8')), 'distribution inventory');
  const notices = await readFile(noticesFile, 'utf8');

  if (manifest.schemaVersion !== 1 || !SAFE_ID.test(string(manifest.id, 'scanner id')) || !string(manifest.version, 'scanner version')) throw new Error('Scanner manifest identity invalid');
  if (!/@sha256:[a-f\d]{64}$/i.test(string(manifest.imageRef, 'scanner imageRef'))) throw new Error('Scanner image must be pinned by immutable digest');
  if (!Array.isArray(registry.components) || registry.components.length === 0) throw new Error('Missing component inventory');
  if (!Array.isArray(inventory.componentIds) || inventory.componentIds.length === 0) throw new Error('Missing distribution SBOM components');
  const review = obj(manifest.review, 'scanner review');
  for (const key of ['reviewer', 'evidenceRef', 'reviewedAt']) string(review[key], `scanner review.${key}`);
  if (!Number.isFinite(Date.parse(review.reviewedAt))) throw new Error('Scanner review timestamp invalid');
  // The evidenceRef documents human/legal review; it does not confer legal approval automatically.
  const ids = new Set();
  const bundles = new Set();
  const normalized = [];
  for (const [index, raw] of registry.components.entries()) {
    const component = obj(raw, `component[${index}]`);
    const label = `component[${index}]`;
    const id = string(component.id, `${label}.id`);
    if (!SAFE_ID.test(id) || ids.has(id)) throw new Error(`${label} duplicate/invalid component identity`);
    ids.add(id);
    const name = string(component.name, `${label}.name`);
    const version = string(component.version, `${label}.version`);
    if (!/^https:\/\/[^\s]+$/.test(string(component.sourceUrl, `${label}.sourceUrl`))) throw new Error(`${label} requires HTTPS upstream source URL`);
    string(component.copyright, `${label}.copyright`);
    permittedLicense(component, label);
    const notice = string(component.notice, `${label}.notice`);
    if (!notices.includes(notice) || !notice.includes(name) || !notice.includes(version)) throw new Error(`${label} missing applicable notice block`);
    const licenseFile = safePath(component.licenseFile, `${label}.licenseFile`);
    if (!licenseFile.startsWith('LICENSES/')) throw new Error(`${label} license text must be under LICENSES/`);
    const licensePath = await fileInside(root, licenseFile, `${label} license text`);
    if ((await readFile(licensePath, 'utf8')).trim().length < 50) throw new Error(`${label} full license text missing`);
    if (await hashFile(licensePath) !== sha(component.licenseSha256, `${label}.licenseSha256`)) throw new Error(`${label} license text digest mismatch`);
    const bundleFile = safePath(component.artifactFile, `${label}.artifactFile`);
    const bundlePath = await fileInside(root, bundleFile, `${label} artifact`);
    if (await hashFile(bundlePath) !== sha(component.artifactSha256, `${label}.artifactSha256`)) throw new Error(`${label} artifact digest mismatch`);
    if (bundles.has(bundleFile)) throw new Error(`${label} duplicate artifact ownership`);
    bundles.add(bundleFile);
    normalized.push({ id, name, version, selectedLicense: component.selectedLicense });
  }
  const inventoryIds = new Set();
  for (const id of inventory.componentIds) {
    if (typeof id !== 'string' || inventoryIds.has(id) || !ids.has(id)) throw new Error('Distribution SBOM has duplicate or unknown component identity');
    inventoryIds.add(id);
  }
  if (inventoryIds.size !== ids.size) throw new Error('Distribution SBOM/component register incomplete');
  const expectedFiles = new Set([
    'SCANNER_RELEASE_MANIFEST.json', 'THIRD_PARTY_COMPONENTS.json',
    'THIRD_PARTY_NOTICES.txt', 'DISTRIBUTION_SBOM.json',
    ...registry.components.map(component => component.licenseFile),
    ...bundles
  ]);
  async function enumerate(directory = root, prefix = '') {
    for (const entry of await readdir(directory, { withFileTypes: true })) {
      const name = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (entry.isSymbolicLink()) throw new Error(`Undeclared scanner bundle symlink: ${name}`);
      if (entry.isDirectory()) await enumerate(resolve(directory, entry.name), name);
      else if (!entry.isFile() || !expectedFiles.has(name)) throw new Error(`Undeclared scanner bundle file: ${name}`);
    }
  }
  await enumerate();

  // Reject untracked payloads: exact non-notice, non-manifest distribution files must be declared.
  if (!Array.isArray(inventory.artifactFiles) || inventory.artifactFiles.length !== bundles.size ||
      new Set(inventory.artifactFiles).size !== bundles.size || inventory.artifactFiles.some(path => !bundles.has(path))) {
    throw new Error('Distribution SBOM artifact inventory differs from delivered components');
  }
  return { status: 'pass', scannerId: manifest.id, scannerVersion: manifest.version, componentCount: normalized.length, imageRef: manifest.imageRef, components: normalized };
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const directory = process.argv[2];
  if (!directory) { console.error('Usage: node verify-managed-scanner-license.mjs <release-directory>'); process.exitCode = 2; }
  else {
    try {
      const result = await verifyManagedScannerLicenseRelease(directory);
      console.log(JSON.stringify(result, null, 2));
    } catch (error) {
      console.error(JSON.stringify({ status: 'fail', message: error instanceof Error ? error.message : String(error) }));
      process.exitCode = 1;
    }
  }
}
