import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';

export const MAGIC = Buffer.from('RM01', 'ascii');
export const PREFIX_BYTES = 12;
export const DEFAULT_MAX_HEADER_BYTES = 262_144;
export const DEFAULT_MAX_PAYLOAD_BYTES = 16_777_216;
export const IPC_SCHEMA = 'rigmesh.ipc.v1';
export const IPC_HOST = '127.0.0.1';
export const INFO_FILE = 'ipc.json';
export const TOKEN_FILE = 'ipc-token';
const TOKEN_PATTERN = /^[0-9a-f]{64}$/;

function escapeNonAsciiLowercase(json) {
  return json.replace(/[\u0080-\uffff]/g, (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, '0')}`);
}

export function encodeFrame(
  header,
  payload = Buffer.alloc(0),
  { maxHeaderBytes = DEFAULT_MAX_HEADER_BYTES, maxPayloadBytes = DEFAULT_MAX_PAYLOAD_BYTES } = {},
) {
  if (maxHeaderBytes <= 0 || maxPayloadBytes < 0) {
    throw new Error('Invalid frame size limits.');
  }
  if (header === null || typeof header !== 'object') {
    throw new Error('Frame header must decode to an object/array.');
  }
  const payloadBuf = Buffer.isBuffer(payload) ? payload : Buffer.from(payload);
  const headerJson = escapeNonAsciiLowercase(JSON.stringify(header));
  const headerBuf = Buffer.from(headerJson, 'utf8');

  if (headerBuf.length > maxHeaderBytes) {
    throw new Error(`Header exceeds max size (${headerBuf.length} > ${maxHeaderBytes}).`);
  }
  if (payloadBuf.length > maxPayloadBytes) {
    throw new Error(`Payload exceeds max size (${payloadBuf.length} > ${maxPayloadBytes}).`);
  }

  const prefix = Buffer.allocUnsafe(PREFIX_BYTES);
  MAGIC.copy(prefix, 0);
  prefix.writeUInt32BE(headerBuf.length, 4);
  prefix.writeUInt32BE(payloadBuf.length, 8);
  return Buffer.concat([prefix, headerBuf, payloadBuf]);
}

/**
 * Drain all complete RM01 frames from a Buffer.
 * Returns { frames, rest } where rest contains trailing partial bytes.
 */
export function drainFrames(
  buffer,
  { maxHeaderBytes = DEFAULT_MAX_HEADER_BYTES, maxPayloadBytes = DEFAULT_MAX_PAYLOAD_BYTES } = {},
) {
  const buf = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer);
  const frames = [];
  let offset = 0;

  while (buf.length - offset >= PREFIX_BYTES) {
    if (!buf.subarray(offset, offset + 4).equals(MAGIC)) {
      throw new Error('Invalid frame magic.');
    }
    const headerLen = buf.readUInt32BE(offset + 4);
    const payloadLen = buf.readUInt32BE(offset + 8);
    if (headerLen <= 0 || headerLen > maxHeaderBytes) {
      throw new Error(`Frame header length out of bounds: ${headerLen}.`);
    }
    if (payloadLen > maxPayloadBytes) {
      throw new Error(`Frame payload length out of bounds: ${payloadLen}.`);
    }
    const frameSize = PREFIX_BYTES + headerLen + payloadLen;
    if (buf.length - offset < frameSize) {
      break;
    }

    const headerRaw = buf.subarray(offset + PREFIX_BYTES, offset + PREFIX_BYTES + headerLen).toString('utf8');
    const payload = Buffer.from(buf.subarray(offset + PREFIX_BYTES + headerLen, offset + frameSize));

    let decoded;
    try {
      decoded = JSON.parse(headerRaw);
    } catch {
      throw new Error('Malformed JSON frame header.');
    }
    if (decoded === null || typeof decoded !== 'object') {
      throw new Error('Frame header must decode to an object/array.');
    }

    frames.push({ header: decoded, payload });
    offset += frameSize;
  }

  return {
    frames,
    rest: offset > 0 ? Buffer.from(buf.subarray(offset)) : buf,
  };
}

export function decodeSingle(bytes, opts = {}) {
  const { frames, rest } = drainFrames(bytes, opts);
  if (frames.length !== 1 || rest.length !== 0) {
    throw new Error('Expected exactly one complete frame.');
  }
  return frames[0];
}

function isBareTokenFilename(name) {
  if (typeof name !== 'string' || name.length === 0) {
    return false;
  }
  if (name === '.' || name === '..') {
    return false;
  }
  if (name.includes('/') || name.includes('\\') || name.includes(':') || name.includes('\0')) {
    return false;
  }
  return path.posix.basename(name) === name && path.win32.basename(name) === name;
}

export function validateIpcInfo(data) {
  if (data === null || typeof data !== 'object' || Array.isArray(data)) {
    throw new Error('ipc info must be a JSON object');
  }
  if (data.schema !== IPC_SCHEMA) {
    throw new Error('schema must equal rigmesh.ipc.v1');
  }
  if (data.host !== IPC_HOST) {
    throw new Error('host must be literal IPv4 loopback 127.0.0.1');
  }
  if (!Number.isInteger(data.port) || data.port < 1 || data.port > 65535) {
    throw new Error('port must be an integer between 1 and 65535');
  }
  if (!Number.isInteger(data.pid) || data.pid < 1) {
    throw new Error('pid must be a positive integer');
  }
  if (!isBareTokenFilename(data.token_file)) {
    throw new Error('token_file must be a bare filename without path traversal');
  }
  return {
    schema: IPC_SCHEMA,
    host: IPC_HOST,
    port: data.port,
    pid: data.pid,
    php_version: typeof data.php_version === 'string' ? data.php_version : '',
    started_unix: Number.isInteger(data.started_unix) ? data.started_unix : 0,
    token_file: data.token_file,
  };
}

export function validateIpcToken(token) {
  if (typeof token !== 'string' || !TOKEN_PATTERN.test(token)) {
    throw new Error('token must be exactly 64 lowercase hex characters');
  }
  return token;
}

function readRegularFileNoSymlink(filePath) {
  const stat = fs.lstatSync(filePath);
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new Error(`Refusing symlink or non-regular IPC file: ${path.basename(filePath)}`);
  }
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
  const fd = fs.openSync(filePath, flags);
  try {
    return fs.readFileSync(fd, 'utf8');
  } finally {
    fs.closeSync(fd);
  }
}

export function readIpcInfo(stateDir) {
  const dirStat = fs.lstatSync(stateDir);
  if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
    throw new Error('Refusing symlink IPC state directory');
  }
  const raw = readRegularFileNoSymlink(path.join(stateDir, INFO_FILE));
  let decoded;
  try {
    decoded = JSON.parse(raw);
  } catch {
    throw new Error('Malformed ipc.json');
  }
  return validateIpcInfo(decoded);
}

export function readIpcToken(stateDir, tokenFile = TOKEN_FILE) {
  if (!isBareTokenFilename(tokenFile)) {
    throw new Error('token_file must be a bare filename without path traversal');
  }
  const dirStat = fs.lstatSync(stateDir);
  if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
    throw new Error('Refusing symlink IPC state directory');
  }
  const raw = readRegularFileNoSymlink(path.join(stateDir, tokenFile)).trim();
  return validateIpcToken(raw);
}

export function sendRequest({ host = IPC_HOST, port, token, op, params = {}, payload = Buffer.alloc(0), timeoutMs = 2000 }) {
  if (host !== IPC_HOST) {
    return Promise.reject(new Error('host must be literal IPv4 loopback 127.0.0.1'));
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return Promise.reject(new Error('rigmesh IPC port is not configured.'));
  }
  if (typeof token !== 'string' || token.length === 0) {
    return Promise.reject(new Error('rigmesh IPC auth token is required.'));
  }

  const header = { ...params, op, token };
  const wire = encodeFrame(header, payload);

  return new Promise((resolve, reject) => {
    let settled = false;
    const chunks = [];
    let totalBytes = 0;
    let expectedFrameBytes = -1;
    const finish = (err, val) => {
      if (settled) {
        return;
      }
      settled = true;
      socket.destroy();
      if (err) {
        reject(err);
      } else {
        resolve(val);
      }
    };

    const socket = net.createConnection({ host: IPC_HOST, port });
    socket.setTimeout(timeoutMs, () => finish(new Error('rigmesh IPC request timed out.')));
    socket.on('error', (err) => finish(err));
    socket.on('connect', () => {
      socket.write(wire);
    });
    socket.on('data', (chunk) => {
      chunks.push(chunk);
      totalBytes += chunk.length;
      if (totalBytes < PREFIX_BYTES) {
        return;
      }
      if (expectedFrameBytes < 0) {
        const prefix = chunks.length === 1 && chunks[0].length >= PREFIX_BYTES
          ? chunks[0]
          : Buffer.concat(chunks, totalBytes);
        if (chunks.length > 1) {
          chunks.length = 0;
          chunks.push(prefix);
        }
        if (!prefix.subarray(0, 4).equals(MAGIC)) {
          finish(new Error('Invalid RM01 frame magic.'));
          return;
        }
        const headerLen = prefix.readUInt32BE(4);
        const payloadLen = prefix.readUInt32BE(8);
        if (headerLen > DEFAULT_MAX_HEADER_BYTES || payloadLen > DEFAULT_MAX_PAYLOAD_BYTES) {
          finish(new Error('RM01 frame exceeds maximum allowed size.'));
          return;
        }
        expectedFrameBytes = PREFIX_BYTES + headerLen + payloadLen;
      }
      if (totalBytes < expectedFrameBytes) {
        return;
      }
      const buf = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks, totalBytes);
      let drained;
      try {
        drained = drainFrames(buf);
      } catch (err) {
        finish(err);
        return;
      }
      if (drained.frames.length > 0) {
        const reply = drained.frames[0];
        if (reply.header === null || typeof reply.header !== 'object' || Array.isArray(reply.header)) {
          finish(new Error('RM01 reply header must be a JSON object.'));
          return;
        }
        if ('error' in reply.header) {
          finish(new Error(String(reply.header.error)));
          return;
        }
        finish(null, reply);
      }
    });
    socket.on('end', () => {
      if (!settled) {
        finish(new Error('rigmesh IPC server closed connection early.'));
      }
    });
  });
}

export function createClient({ host = IPC_HOST, port, token, timeoutMs = 2000 }) {
  if (host !== IPC_HOST) {
    throw new Error('host must be literal IPv4 loopback 127.0.0.1');
  }
  const req = (op, params = {}, payload = Buffer.alloc(0)) =>
    sendRequest({ host, port, token, op, params, payload, timeoutMs });

  return {
    request: req,
    status: async () => (await req('status')).header,
    inventory: async () => (await req('inventory')).header,
    metrics: async () => (await req('metrics')).header,
    capabilities: async () => (await req('capabilities')).header,
    bsmCall: (subOp, params = {}, payload = Buffer.alloc(0)) =>
      req(subOp.startsWith('bsm.') ? subOp : `bsm.${subOp}`, params, payload),
    bsmStatus: async (params = {}) => (await req('bsm.status', params)).header,
    bsmStart: async (params = {}) => (await req('bsm.start', params)).header,
    bsmStop: async (params = {}) => (await req('bsm.stop', params)).header,
    bsmLogs: async (params = {}) => (await req('bsm.logs', params)).header,
    jobSubmit: async (workloadId, params = {}, opts = {}) =>
      (await req('job.submit', { workload_id: workloadId, params, ...opts })).header,
    jobStatus: async (opts = {}) =>
      (await req('job.status', typeof opts === 'string' ? { job_id: opts } : opts)).header,
    jobLogs: async (jobId, { limit = 200, offset = 0 } = {}) =>
      (await req('job.logs', { job_id: jobId, limit, offset })).header,
    jobCancel: async (jobId, reason = 'canceled') =>
      (await req('job.cancel', { job_id: jobId, reason })).header,
    jobArtifacts: async (jobId) =>
      (await req('job.artifacts', { job_id: jobId })).header,
  };
}

export function createClientFromStateDir(stateDir, { timeoutMs = 2000 } = {}) {
  const info = readIpcInfo(stateDir);
  const token = readIpcToken(stateDir, info.token_file);
  return createClient({ host: info.host, port: info.port, token, timeoutMs });
}
