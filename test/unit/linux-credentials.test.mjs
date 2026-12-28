import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  QWSG_MAGIC,
  QWSG_VERSION,
  SECURITY_GUARD_BUSINESS_ID,
  isQwsgAuthFile,
  linuxAuthKeyId,
  decryptQwsgAuthFile,
  encryptQwsgAuthPayload,
} from '../../lib/linux-keyring.js';
import { defaultAppDataDir, loadCredentials } from '../../lib/credentials.js';
import { installRootCandidates } from '../../lib/runtime-identity.js';
import { ErrorCode } from '../../lib/errors.js';

const LINUX_ONLY = process.platform !== 'linux' ? 'Linux only' : false;

function fakeNative(plaintext = '{}') {
  const calls = [];
  return {
    calls,
    init(business) { calls.push(['init', business]); return 0; },
    generateKey(business, keyId, rotate) { calls.push(['generateKey', business, keyId, rotate]); return 0; },
    encrypt(business, keyId, buf) {
      calls.push(['encrypt', business, keyId, buf.length]);
      return { code: 0, data: Buffer.from('cipher-' + buf.toString('utf8')).toString('base64') };
    },
    decrypt(business, keyId, text) {
      calls.push(['decrypt', business, keyId, text.length]);
      return { code: 0, data: plaintext };
    },
  };
}

test('isQwsgAuthFile recognizes QWSG v1 header only', () => {
  assert.equal(isQwsgAuthFile(Buffer.concat([QWSG_MAGIC, Buffer.from([QWSG_VERSION]), Buffer.from('AAAA')])), true);
  assert.equal(isQwsgAuthFile(Buffer.from('v10short')), false);
  assert.equal(isQwsgAuthFile(Buffer.concat([QWSG_MAGIC, Buffer.from([2]), Buffer.from('AAAA')])), false);
});

test('linuxAuthKeyId matches client LinuxAuthStorage derivation', () => {
  const file = '/home/aowu/.config/QwenWorkCN/auth-v2.dat';
  const expected = 'auth-' + crypto.createHash('sha256')
    .update(JSON.stringify(['QwenWorkCN', 'auth-v2.dat']))
    .digest('hex').slice(0, 24);
  assert.equal(linuxAuthKeyId(file), expected);
});

test('decryptQwsgAuthFile / encryptQwsgAuthPayload use SecurityGuard contract', { skip: LINUX_ONLY }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qwen-qwsg-'));
  const file = path.join(dir, 'auth-v2.dat');
  try {
    const plain = JSON.stringify({ token: 'demo', refreshToken: 'r', expiresAt: '2027-01-01T00:00:00Z' });
    const native = fakeNative(plain);
    const payload = encryptQwsgAuthPayload(file, plain, { native });
    assert.equal(payload.subarray(0, 4).toString('ascii'), 'QWSG');
    assert.equal(payload[4], QWSG_VERSION);
    fs.writeFileSync(file, payload);
    assert.equal(decryptQwsgAuthFile(file, { native }), plain);
    assert.ok(native.calls.some(([op]) => op === 'generateKey'));
    assert.ok(native.calls.some(([op]) => op === 'decrypt'));
    assert.equal(SECURITY_GUARD_BUSINESS_ID, 'qwenwork');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('decryptQwsgAuthFile rejects non-QWSG payload and native failure', { skip: LINUX_ONLY }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qwen-qwsg-neg-'));
  const file = path.join(dir, 'auth-v2.dat');
  try {
    fs.writeFileSync(file, Buffer.from('v10short'));
    assert.throws(() => decryptQwsgAuthFile(file, { native: fakeNative() }), (e) => e.code === ErrorCode.CREDENTIALS_MALFORMED);
    fs.writeFileSync(file, Buffer.concat([QWSG_MAGIC, Buffer.from([QWSG_VERSION]), Buffer.from('AAAA')]));
    assert.throws(() => decryptQwsgAuthFile(file, { native: { init: () => 0, generateKey: () => 0, decrypt: () => ({ code: -1 }) } }), (e) => e.code === ErrorCode.DECRYPT_FAILED);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('loadCredentials reads Linux QWSG auth-v2.dat without Local State', { skip: LINUX_ONLY }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qwen-linux-cred-'));
  const file = path.join(dir, 'auth-v2.dat');
  try {
    const plain = JSON.stringify({
      schemaVersion: 3,
      token: 'jwt-demo',
      refreshToken: 'refresh-demo',
      expiresAt: new Date(Date.now() + 3600_000).toISOString(),
      user: { name: 'Tester' },
    });
    fs.writeFileSync(file, encryptQwsgAuthPayload(file, plain, { native: fakeNative(plain) }));
    const creds = loadCredentials({ appDataDir: dir, native: fakeNative(plain) });
    assert.equal(creds.token, 'jwt-demo');
    assert.equal(creds.refreshToken, 'refresh-demo');
    assert.equal(creds.source, 'auth-v2');
    assert.equal(creds.linuxAuth, true);
    assert.equal(creds.masterKey, null);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('defaultAppDataDir uses XDG_CONFIG_HOME on Linux', { skip: LINUX_ONLY }, () => {
  assert.equal(defaultAppDataDir({ XDG_CONFIG_HOME: '/tmp/xdg-config' }), path.join('/tmp/xdg-config', 'QwenWorkCN'));
  assert.equal(defaultAppDataDir({ HOME: '/tmp/home' }), path.join('/tmp/home', '.config', 'QwenWorkCN'));
});

test('installRootCandidates on Linux includes XDG and /opt, excludes Windows AppData', { skip: LINUX_ONLY }, () => {
  const list = installRootCandidates({ XDG_CONFIG_HOME: '/tmp/xdg-config', HOME: '/tmp/home' });
  assert.ok(list.includes(path.join('/tmp/xdg-config', 'QwenWorkCN')));
  assert.ok(list.includes('/opt/apps/QwenWorkCN') || list.includes('/opt/QwenWorkCN'));
  assert.ok(list.every((p) => !p.includes('AppData')));
});
