import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { derivePeanutsKey, resolveLinuxMasterKey, LINUX_MASTER_KEY_ENV } from '../../lib/linux-keyring.js';
import { defaultAppDataDir, decryptV10, encryptV10, loadCredentials } from '../../lib/credentials.js';
import { installRootCandidates } from '../../lib/runtime-identity.js';
import { ErrorCode } from '../../lib/errors.js';

const LINUX_ONLY = process.platform !== 'linux' ? 'Linux only' : false;

test('derivePeanutsKey returns Chromium Linux 16-byte key', () => {
  assert.equal(derivePeanutsKey().length, 16);
  assert.deepEqual(derivePeanutsKey(), derivePeanutsKey());
});

test('resolveLinuxMasterKey rejects empty and invalid base64', { skip: LINUX_ONLY }, () => {
  assert.throws(() => resolveLinuxMasterKey(''), (e) => e.code === ErrorCode.CREDENTIALS_MALFORMED);
  assert.throws(() => resolveLinuxMasterKey(null), (e) => e.code === ErrorCode.CREDENTIALS_MALFORMED);
});

test('resolveLinuxMasterKey uses explicit env key (hex and base64)', { skip: LINUX_ONLY }, () => {
  const key = crypto.randomBytes(32);
  const hex = resolveLinuxMasterKey('YQ==', { env: { [LINUX_MASTER_KEY_ENV]: key.toString('hex') } });
  assert.equal(hex.mode, 'env-key');
  assert.deepEqual(hex.key, key);
  const b64 = resolveLinuxMasterKey('YQ==', { env: { [LINUX_MASTER_KEY_ENV]: key.toString('base64') } });
  assert.deepEqual(b64.key, key);
});

test('resolveLinuxMasterKey uses Secret Service lookup when available', { skip: LINUX_ONLY }, () => {
  const key = crypto.randomBytes(16);
  const result = resolveLinuxMasterKey('YQ==', { env: {}, lookup: (app) => app === 'QwenWorkCN' ? key : null });
  assert.equal(result.mode, 'libsecret');
  assert.deepEqual(result.key, key);
});

test('resolveLinuxMasterKey supports peanuts prefix (raw 16-byte and CBC-wrapped 32-byte)', { skip: LINUX_ONLY }, () => {
  const raw16 = crypto.randomBytes(16);
  const plain = Buffer.concat([Buffer.from('peanuts'), raw16]).toString('base64');
  assert.deepEqual(resolveLinuxMasterKey(plain, { env: {}, lookup: () => null }), { key: raw16, mode: 'peanuts' });

  const wrapped32 = crypto.randomBytes(32);
  const cipher = crypto.createCipheriv('aes-128-cbc', derivePeanutsKey(), Buffer.alloc(16, 0x20));
  const enc = Buffer.concat([cipher.update(wrapped32), cipher.final()]);
  const wrapped = Buffer.concat([Buffer.from('peanuts'), enc]).toString('base64');
  assert.deepEqual(resolveLinuxMasterKey(wrapped, { env: {}, lookup: () => null }), { key: wrapped32, mode: 'peanuts' });
});

test('resolveLinuxMasterKey throws actionable UNSUPPORTED_PLATFORM when no key source', { skip: LINUX_ONLY }, () => {
  assert.throws(
    () => resolveLinuxMasterKey(Buffer.from('opaque-key-material').toString('base64'), { env: {}, lookup: () => null }),
    (e) => e.code === ErrorCode.UNSUPPORTED_PLATFORM && /secret-tool|QWENWORK_LINUX_MASTER_KEY/.test(e.message),
  );
});

test('decryptV10 / encryptV10 round trip with Linux 16-byte key (v10 and v11)', () => {
  const key = crypto.randomBytes(16);
  const plain = JSON.stringify({ token: 'demo', user: { name: 'Tester' } });
  const v10 = encryptV10(plain, key);
  assert.equal(v10.subarray(0, 3).toString('ascii'), 'v10');
  assert.equal(decryptV10(v10, key), plain);
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv('aes-128-cbc', key, iv);
  const v11 = Buffer.concat([Buffer.from('v11'), iv, cipher.update(Buffer.from(plain, 'utf8')), cipher.final()]);
  assert.equal(decryptV10(v11, key), plain);
});

test('defaultAppDataDir uses XDG_CONFIG_HOME on Linux', { skip: LINUX_ONLY }, () => {
  assert.equal(
    defaultAppDataDir({ XDG_CONFIG_HOME: '/tmp/xdg-config' }),
    path.join('/tmp/xdg-config', 'QwenWorkCN'),
  );
  assert.equal(
    defaultAppDataDir({ HOME: '/tmp/home' }),
    path.join('/tmp/home', '.config', 'QwenWorkCN'),
  );
});

test('installRootCandidates on Linux includes XDG and /opt, excludes Windows AppData', { skip: LINUX_ONLY }, () => {
  const list = installRootCandidates({ XDG_CONFIG_HOME: '/tmp/xdg-config', HOME: '/tmp/home' });
  assert.equal(list[0], undefined === process.env.QWEN_INSTALL_ROOT ? path.join('/tmp/xdg-config', 'QwenWorkCN') : list[0]);
  assert.ok(list.includes('/opt/QwenWorkCN'));
  assert.ok(list.includes('/usr/share/qwenworkcn'));
  assert.ok(list.every((p) => !p.includes('AppData')));
});

test('loadCredentials reads Linux auth-v2.dat with peanuts master key', { skip: LINUX_ONLY }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qwen-linux-cred-'));
  try {
    const key = crypto.randomBytes(16);
    fs.writeFileSync(path.join(dir, 'Local State'), JSON.stringify({
      os_crypt: { encrypted_key: Buffer.concat([Buffer.from('peanuts'), key]).toString('base64') },
    }));
    const payload = JSON.stringify({
      token: 'jwt-demo',
      refreshToken: 'refresh-demo',
      expiresAt: new Date(Date.now() + 3600_000).toISOString(),
    });
    fs.writeFileSync(path.join(dir, 'auth-v2.dat'), encryptV10(payload, key));
    const creds = loadCredentials({ appDataDir: dir, env: {}, lookup: () => null });
    assert.equal(creds.token, 'jwt-demo');
    assert.equal(creds.refreshToken, 'refresh-demo');
    assert.deepEqual(creds.masterKey, key);
    assert.equal(creds.source, 'auth-v2');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
