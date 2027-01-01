import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  createClient,
  createClientFromStateDir,
  decodeSingle,
  drainFrames,
  encodeFrame,
  readIpcInfo,
  readIpcToken,
  validateIpcInfo,
  validateIpcToken,
} from '../index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const specPath = path.resolve(__dirname, '..', '..', 'conformance', 'rm01-conformance.json');
const spec = JSON.parse(fs.readFileSync(specPath, 'utf8'));

test('valid frames match exact wire_hex and round-trip', () => {
  for (const vec of spec.valid_frames) {
    const payload = Buffer.from(vec.payload_base64, 'base64');
    const expectedWire = Buffer.from(vec.wire_hex, 'hex');
    const encoded = encodeFrame(vec.header, payload);
    assert.deepEqual(encoded, expectedWire, `wire_hex mismatch for ${vec.name}`);

    const decoded = decodeSingle(expectedWire);
    assert.deepEqual(decoded.header, vec.header, `header mismatch for ${vec.name}`);
    assert.deepEqual(decoded.payload, payload, `payload mismatch for ${vec.name}`);
  }
});

test('drainFrames handles partial chunks and concatenated frames', () => {
  const concatenated = Buffer.concat(
    spec.valid_frames.map((v) => encodeFrame(v.header, Buffer.from(v.payload_base64, 'base64'))),
  );
  let buf = Buffer.alloc(0);
  const collected = [];
  for (let i = 0; i < concatenated.length; i += 5) {
    buf = Buffer.concat([buf, concatenated.subarray(i, i + 5)]);
    const { frames, rest } = drainFrames(buf);
    buf = rest;
    collected.push(...frames);
  }
  assert.equal(buf.length, 0);
  assert.equal(collected.length, spec.valid_frames.length);
  for (let i = 0; i < spec.valid_frames.length; i += 1) {
    assert.deepEqual(collected[i].header, spec.valid_frames[i].header);
    assert.deepEqual(collected[i].payload, Buffer.from(spec.valid_frames[i].payload_base64, 'base64'));
  }
});

test('invalid frames fail with expected errors', () => {
  for (const vec of spec.invalid_frames) {
    const wire = Buffer.from(vec.wire_hex, 'hex');
    assert.throws(
      () => decodeSingle(wire),
      (err) => err instanceof Error && err.message === vec.expected_error,
      `unexpected error for ${vec.name}`,
    );
  }
});

test('ipc_info and ipc_token conformance vectors', () => {
  const valid = validateIpcInfo(spec.ipc_info_valid);
  assert.equal(valid.host, '127.0.0.1');
  assert.equal(valid.port, 47821);

  for (const vec of spec.ipc_info_invalid) {
    assert.throws(() => validateIpcInfo(vec.info), `expected rejection for ${vec.name}`);
  }

  assert.equal(validateIpcToken(spec.ipc_token_valid), spec.ipc_token_valid);
  for (const vec of spec.ipc_token_invalid) {
    assert.throws(() => validateIpcToken(vec.token), `expected token rejection for ${vec.name}`);
  }
});

test('readIpcInfo and readIpcToken refuse symlinks', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'rigmesh-node-sdk-'));
  try {
    const realInfo = path.join(tmp, 'real.json');
    const realTok = path.join(tmp, 'real-tok');
    fs.writeFileSync(realInfo, JSON.stringify(spec.ipc_info_valid), 'utf8');
    fs.writeFileSync(realTok, spec.ipc_token_valid, 'utf8');
    fs.symlinkSync(realInfo, path.join(tmp, 'ipc.json'));
    fs.symlinkSync(realTok, path.join(tmp, 'ipc-token'));

    assert.throws(() => readIpcInfo(tmp));
    assert.throws(() => readIpcToken(tmp));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('loopback mock round-trip with bsm.* and job.* helpers', async () => {
  const token = spec.ipc_token_valid;
  const jobs = new Map();
  const server = net.createServer((socket) => {
    let buf = Buffer.alloc(0);
    socket.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      const { frames, rest } = drainFrames(buf);
      buf = rest;
      if (frames.length === 0) {
        return;
      }
      const hdr = frames[0].header;
      let reply;
      if (hdr.token !== token) {
        reply = { error: 'unauthorized' };
      } else if (hdr.op === 'status') {
        reply = { ok: true, schema: 'rigmesh.node.status.v1' };
      } else if (hdr.op === 'bsm.status') {
        reply = { ok: true, service: 'running' };
      } else if (hdr.op === 'job.submit') {
        const jid = hdr.job_id || 'job_node_1';
        const job = { job_id: jid, workload_id: hdr.workload_id, state: 'queued' };
        jobs.set(jid, job);
        reply = { ok: true, job };
      } else if (hdr.op === 'job.status') {
        reply = { ok: true, job: jobs.get(hdr.job_id) };
      } else if (hdr.op === 'job.logs') {
        reply = { ok: true, lines: [{ message: 'booted' }] };
      } else if (hdr.op === 'job.artifacts') {
        reply = { ok: true, artifacts: [{ checkpoint_id: 'ckpt_n1' }] };
      } else if (hdr.op === 'job.cancel') {
        const job = jobs.get(hdr.job_id);
        job.state = 'canceled';
        reply = { ok: true, job };
      } else {
        reply = { error: 'unknown op' };
      }
      socket.end(encodeFrame(reply));
    });
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'rigmesh-node-ipc-'));
  try {
    fs.writeFileSync(path.join(tmp, 'ipc.json'), JSON.stringify({ ...spec.ipc_info_valid, port }), 'utf8');
    fs.writeFileSync(path.join(tmp, 'ipc-token'), token, 'utf8');

    const client = createClientFromStateDir(tmp, { timeoutMs: 2000 });
    assert.equal((await client.status()).ok, true);
    assert.equal((await client.bsmStatus()).service, 'running');
    assert.equal((await client.jobSubmit('demo.node', { a: 1 }, { job_id: 'job_n1' })).job.state, 'queued');
    assert.equal((await client.jobStatus('job_n1')).job.workload_id, 'demo.node');
    assert.equal((await client.jobLogs('job_n1')).lines[0].message, 'booted');
    assert.equal((await client.jobArtifacts('job_n1')).artifacts[0].checkpoint_id, 'ckpt_n1');
    assert.equal((await client.jobCancel('job_n1', 'stop')).job.state, 'canceled');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
    await new Promise((resolve) => server.close(resolve));
  }
});

test('sendRequest reassembles multi-chunk fragmented RM01 replies without quadratic concat', async () => {
  const token = 'b'.repeat(64);
  const bigPayload = Buffer.alloc(96 * 1024, 0x5a);
  const server = net.createServer((socket) => {
    let buf = Buffer.alloc(0);
    socket.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      const { frames } = drainFrames(buf);
      if (frames.length === 0) return;
      const wire = encodeFrame({ ok: true, size: bigPayload.length }, bigPayload);
      // Trickle header in tiny slices followed by 8 KiB payload slices
      socket.write(wire.subarray(0, 5));
      setTimeout(() => {
        socket.write(wire.subarray(5, 19));
        for (let off = 19; off < wire.length; off += 8192) {
          socket.write(wire.subarray(off, Math.min(wire.length, off + 8192)));
        }
        socket.end();
      }, 5);
    });
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  try {
    const client = createClient({ port, token, timeoutMs: 2000 });
    const reply = await client.request('blob.fetch');
    assert.equal(reply.header.ok, true);
    assert.equal(reply.header.size, bigPayload.length);
    assert.equal(Buffer.compare(reply.payload, bigPayload), 0);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
