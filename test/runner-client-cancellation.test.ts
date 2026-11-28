import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { DEFAULT_CONFIG } from '../src/config/defaults.js';
import { RunnerClient } from '../src/execution/runner-client.js';

async function fixture() {
  const root = await mkdtemp(join(tmpdir(), 'sc-client-2a-'));
  await writeFile(join(root, 'a.txt'), 'a');
  return root;
}

test('runner client preserves typed execution failure returned as HTTP 422', async () => {
  const root = await fixture();
  const server = createServer(async (req, res) => {
    if (req.method !== 'POST') { res.writeHead(404).end(); return; }
    const chunks: Buffer[] = []; for await (const chunk of req) chunks.push(Buffer.from(chunk));
    const request = JSON.parse(Buffer.concat(chunks).toString('utf8')) as any;
    const body = JSON.stringify({
      schemaVersion: 1, runId: request.runId, scope: request.scope, profileId: request.profileId, profileVersion: 'test', profileDigest: 'a'.repeat(64), rulesIdentity: 'rules:test', inputDigest: request.input.digest,
      outcome: 'failed', errorCode: 'SCANNER_EXECUTION_FAILED', artifacts: [], steps: [], events: [], cleanupConfirmed: true
    });
    res.writeHead(422, { 'content-type': 'application/json' }).end(body);
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address(); if (!address || typeof address === 'string') throw new Error('server address unavailable');
  try {
    const config = structuredClone(DEFAULT_CONFIG);
    const result = await new RunnerClient({ endpoint: `http://127.0.0.1:${address.port}`, token: 'token', tenant: 't', project: 'p', timeoutMs: 5000 })
      .runRepositoryProfile({ runId: 'typed-failure', profileId: 'syft-grype', repositoryRoot: root, config });
    assert.equal(result.outcome, 'failed');
    assert.equal(result.errorCode, 'SCANNER_EXECUTION_FAILED');
  } finally { server.close(); await rm(root, { recursive: true, force: true }); }
});

test('runner client issues authenticated cancellation when caller aborts an active job', async () => {
  const root = await fixture();
  let deleteSeen = false;
  let deleteAuth = '';
  const server = createServer(async (req, res) => {
    if (req.method === 'DELETE') {
      deleteSeen = true; deleteAuth = req.headers.authorization ?? '';
      res.writeHead(202, { 'content-type': 'application/json' }).end('{"cancelled":true}');
      return;
    }
    if (req.method === 'POST') {
      req.resume();
      await new Promise((resolve) => setTimeout(resolve, 1000));
      if (!res.destroyed) res.writeHead(500).end('late');
      return;
    }
    res.writeHead(404).end();
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address(); if (!address || typeof address === 'string') throw new Error('server address unavailable');
  try {
    const config = structuredClone(DEFAULT_CONFIG);
    const controller = new AbortController();
    const run = new RunnerClient({ endpoint: `http://127.0.0.1:${address.port}`, token: 'secret', tenant: 't', project: 'p', timeoutMs: 5000 })
      .runRepositoryProfile({ runId: 'cancel-me', profileId: 'syft-grype', repositoryRoot: root, config, signal: controller.signal });
    setTimeout(() => controller.abort(new Error('test cancellation')), 50);
    await assert.rejects(run, /cancelled/);
    assert.equal(deleteSeen, true);
    assert.equal(deleteAuth, 'Bearer secret');
  } finally { server.close(); await rm(root, { recursive: true, force: true }); }
});


// Use small test-specific limits instead of allocating production-size payloads.
async function boundedResponseFixture(mode: 'declared' | 'streamed' | 'invalid-utf8' | 'duplicate', fn: (client: RunnerClient, root: string, counts: { post: number; cancel: number }) => Promise<void>) {
  const root = await fixture();
  const counts = { post: 0, cancel: 0 };
  const server = createServer((req, res) => {
    if (req.method === 'DELETE') {
      assert.equal(req.headers.authorization, 'Bearer token');
      counts.cancel++; res.writeHead(202).end(); return;
    }
    counts.post++; req.resume();
    req.once('end', () => {
      if (mode === 'declared') res.writeHead(200, { 'content-length': '4096' }).end('x'.repeat(4096));
      else if (mode === 'streamed') { res.writeHead(200); res.write('x'.repeat(700)); res.end('x'.repeat(700)); }
      else if (mode === 'duplicate') res.writeHead(409).end('{"error":"DUPLICATE_RUN_ID"}');
      else res.writeHead(200).end(Buffer.from([0xff, 0xfe]));
    });
  });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  const address = server.address(); if (!address || typeof address === 'string') throw new Error('server address unavailable');
  try {
    const client = new RunnerClient({ endpoint: `http://127.0.0.1:${address.port}`, token: 'token', tenant: 't', project: 'p', timeoutMs: 5000, maxResponseBytes: 1024 });
    await fn(client, root, counts);
  } finally { server.closeAllConnections(); await new Promise<void>(resolve => server.close(() => resolve())); await rm(root, { recursive: true, force: true }); }
}

test('S01-A6: pre-cancelled request does not submit or cancel a remote job', async () => boundedResponseFixture('declared', async (client, root, counts) => {
  const controller = new AbortController(); controller.abort();
  await assert.rejects(client.runRepositoryProfile({ runId: 'pre-cancelled', profileId: 'syft-grype', repositoryRoot: root, config: structuredClone(DEFAULT_CONFIG), signal: controller.signal }), /cancelled/);
  assert.deepEqual(counts, { post: 0, cancel: 0 });
}));
test('S01-A6: cancellation during snapshot does not submit a job', async () => boundedResponseFixture('declared', async (client, root, counts) => {
  const controller = new AbortController();
  const run = client.runRepositoryProfile({ runId: 'capture-cancelled', profileId: 'syft-grype', repositoryRoot: root, config: structuredClone(DEFAULT_CONFIG), signal: controller.signal });
  controller.abort();
  await assert.rejects(run, /cancelled/);
  assert.deepEqual(counts, { post: 0, cancel: 0 });
}));
for (const mode of ['declared', 'streamed', 'invalid-utf8'] as const) {
  test(`S01-A6: ${mode} invalid response fails closed and requests cleanup`, async () => boundedResponseFixture(mode, async (client, root, counts) => {
    await assert.rejects(client.runRepositoryProfile({ runId: `invalid-${mode}`, profileId: 'syft-grype', repositoryRoot: root, config: structuredClone(DEFAULT_CONFIG) }), mode === 'invalid-utf8' ? /UTF-8/i : /byte limit/);
    assert.deepEqual(counts, { post: 1, cancel: 1 });
  }));
}

test('S01-A6: duplicate run rejection does not cancel another active job', async () => boundedResponseFixture('duplicate', async (client, root, counts) => {
  await assert.rejects(client.runRepositoryProfile({ runId: 'duplicate-run', profileId: 'syft-grype', repositoryRoot: root, config: structuredClone(DEFAULT_CONFIG) }), /409/);
  assert.deepEqual(counts, { post: 1, cancel: 0 });
}));
