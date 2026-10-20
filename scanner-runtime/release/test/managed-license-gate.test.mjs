import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, mkdir, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { verifyManagedScannerLicenseRelease } from '../verify-managed-scanner-license.mjs';

const sha = b => createHash('sha256').update(b).digest('hex');
async function fixture() {
  const directory = await mkdtemp(join(tmpdir(), 'sc-licenses-'));
  await mkdir(join(directory, 'LICENSES'));
  await mkdir(join(directory, 'artifacts'));
  const license = 'MIT License\nCopyright 2026 Placeholder Test Vendor\nPermission is hereby granted for test purposes only: this text is NOT an actual upstream license.\n';
  const binary = Buffer.from('fixture scanner bytes; not redistributable product');
  await writeFile(join(directory, 'LICENSES', 'scanner.txt'), license);
  await writeFile(join(directory, 'artifacts', 'scanner.bin'), binary);
  const component = {
    id: 'demo-scanner', name: 'demo-scanner', version: '0.0.1', sourceUrl: 'https://example.org/project',
    copyright: 'Copyright 2026 Test Vendor', licenseExpression: 'MIT', selectedLicense: 'MIT',
    licenseFile: 'LICENSES/scanner.txt', licenseSha256: sha(license),
    artifactFile: 'artifacts/scanner.bin', artifactSha256: sha(binary),
    notice: 'demo-scanner 0.0.1 Copyright 2026 Test Vendor MIT'
  };
  await writeFile(join(directory, 'THIRD_PARTY_NOTICES.txt'), `${component.notice}\n`);
  await writeFile(join(directory, 'THIRD_PARTY_COMPONENTS.json'), JSON.stringify({ components: [component] }));
  await writeFile(join(directory, 'DISTRIBUTION_SBOM.json'), JSON.stringify({ componentIds: ['demo-scanner'], artifactFiles: ['artifacts/scanner.bin'] }));
  await writeFile(join(directory, 'SCANNER_RELEASE_MANIFEST.json'), JSON.stringify({ schemaVersion: 1, id: 'demo-scanner', version: '0.0.1', imageRef: `scanner@sha256:${'a'.repeat(64)}`,
    review: { reviewer: 'test-reviewer', reviewedAt: '2026-10-20T00:00:00Z', evidenceRef: 'FIXTURE-NOT-LEGAL-APPROVAL' } }));
  return { directory, component };
}
async function change(directory, file, modify) {
  const path = join(directory, file);
  const raw = JSON.parse(await readFile(path, 'utf8'));
  modify(raw);
  await writeFile(path, JSON.stringify(raw));
}

test('technical gate accepts internally consistent test-only permissive manifest', async () => {
  const { directory } = await fixture();
  try {
    const result = await verifyManagedScannerLicenseRelease(directory);
    assert.equal(result.componentCount, 1);
    assert.equal(result.status, 'pass');
  } finally { await rm(directory, { recursive: true, force: true }); }
});

test('rejects GPL, LGPL, AGPL, noncommercial and unreviewed SPDX expressions', async () => {
  for (const licenseExpression of ['GPL-3.0-only', 'LGPL-3.0', 'AGPL-3.0-or-later', 'CC-BY-NC-4.0', 'MIT AND GPL-3.0-only', 'Apache-2.0 WITH LLVM-exception']) {
    const { directory } = await fixture();
    try {
      await change(directory, 'THIRD_PARTY_COMPONENTS.json', raw => { raw.components[0].licenseExpression = licenseExpression; raw.components[0].selectedLicense = licenseExpression; });
      await assert.rejects(() => verifyManagedScannerLicenseRelease(directory), /prohibited or unresolved redistribution license/);
    } finally { await rm(directory, { recursive: true, force: true }); }
  }
});

test('dual permissive selection requires recorded review', async () => {
  const { directory } = await fixture();
  try {
    await change(directory, 'THIRD_PARTY_COMPONENTS.json', raw => { raw.components[0].licenseExpression = 'MIT OR Apache-2.0'; });
    await assert.rejects(() => verifyManagedScannerLicenseRelease(directory), /reviewed dual-license/);
    await change(directory, 'THIRD_PARTY_COMPONENTS.json', raw => { raw.components[0].dualLicenseSelectionReviewed = true; });
    assert.equal((await verifyManagedScannerLicenseRelease(directory)).status, 'pass');
  } finally { await rm(directory, { recursive: true, force: true }); }
});

test('rejects missing notices, changes to licenses, tampered binaries and incomplete SBOM', async () => {
  for (const [label, action, error] of [
    ['missing notice', async d => writeFile(join(d, 'THIRD_PARTY_NOTICES.txt'), 'missing'), /missing applicable notice/],
    ['changed license', async d => writeFile(join(d, 'LICENSES', 'scanner.txt'), 'tamper'), /full license text missing|license text digest mismatch/],
    ['tampered binary', async d => writeFile(join(d, 'artifacts', 'scanner.bin'), 'tamper'), /artifact digest mismatch/],
    ['missing SBOM identity', async d => change(d, 'DISTRIBUTION_SBOM.json', v => { v.componentIds = []; }), /Missing distribution SBOM components/],
    ['duplicate SBOM artifact', async d => change(d, 'DISTRIBUTION_SBOM.json', v => { v.artifactFiles.push(v.artifactFiles[0]); }), /distribution SBOM artifact inventory/i]
  ]) {
    const { directory } = await fixture();
    try { await action(directory); await assert.rejects(() => verifyManagedScannerLicenseRelease(directory), error, label); }
    finally { await rm(directory, { recursive: true, force: true }); }
  }
});

test('rejects symlinked license and path traversal', async () => {
  const { directory } = await fixture();
  try {
    // Preserve the original direct file-symlink rejection on systems that
    // permit creating one (ordinary Windows accounts often cannot).
    if (process.platform !== 'win32') {
      await symlink(join(directory, 'LICENSES', 'scanner.txt'),
        join(directory, 'LICENSES', 'file-link.txt'));
      await change(directory, 'THIRD_PARTY_COMPONENTS.json', v => { v.components[0].licenseFile = 'LICENSES/file-link.txt'; });
      await assert.rejects(() => verifyManagedScannerLicenseRelease(directory), /non-symlink/);
    }
    // A directory junction works on ordinary Windows accounts without the
    // privilege required for file symlinks, while retaining a real link attack.
    await mkdir(join(directory, 'LICENSES', 'real'));
    await writeFile(join(directory, 'LICENSES', 'real', 'scanner.txt'),
      await readFile(join(directory, 'LICENSES', 'scanner.txt')));
    await symlink(join(directory, 'LICENSES', 'real'),
      join(directory, 'LICENSES', 'linked'), 'junction');
    await change(directory, 'THIRD_PARTY_COMPONENTS.json', v => { v.components[0].licenseFile = 'LICENSES/linked/scanner.txt'; });
    await assert.rejects(() => verifyManagedScannerLicenseRelease(directory), /non-symlink/);
    await change(directory, 'THIRD_PARTY_COMPONENTS.json', v => { v.components[0].licenseFile = 'LICENSES/..\/unsafe'; });
    await assert.rejects(() => verifyManagedScannerLicenseRelease(directory), /unsafe file path/);
  } finally { await rm(directory, { recursive: true, force: true }); }
});

test('rejects unsigned mutable tool releases and missing human review marker', async () => {
  const { directory } = await fixture();
  try {
    await change(directory, 'SCANNER_RELEASE_MANIFEST.json', v => { v.imageRef = 'scanner:latest'; });
    await assert.rejects(() => verifyManagedScannerLicenseRelease(directory), /immutable digest/);
    await change(directory, 'SCANNER_RELEASE_MANIFEST.json', v => { v.imageRef = `scanner@sha256:${'b'.repeat(64)}`; delete v.review; });
    await assert.rejects(() => verifyManagedScannerLicenseRelease(directory), /scanner review/);
  } finally { await rm(directory, { recursive: true, force: true }); }
});

test('undeclared payloads and symlinks are rejected even when SBOM matches', async () => {
  const { directory } = await fixture();
  try {
    await writeFile(join(directory, 'artifacts', 'unlisted.bin'), 'hidden dependency');
    await assert.rejects(() => verifyManagedScannerLicenseRelease(directory), /Undeclared scanner bundle file/);
    await rm(join(directory, 'artifacts', 'unlisted.bin'));
    await symlink(join(directory, 'LICENSES'), join(directory, 'artifacts', 'unlisted.link'), 'junction');
    await assert.rejects(() => verifyManagedScannerLicenseRelease(directory), /Undeclared scanner bundle symlink/);
  } finally { await rm(directory, { recursive: true, force: true }); }
});
