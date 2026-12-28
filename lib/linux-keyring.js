/**
 * Linux 千问办公桌面端凭据解密（QWSG / SecurityGuard）。
 *
 * 2026-12-28 在本机实测（qwen-work-cn 2.5.0-26122201，Debian .deb，x64）：
 *   - 凭据目录：\$XDG_CONFIG_HOME/QwenWorkCN（默认 ~/.config/QwenWorkCN）
 *   - 凭据文件：auth-v2.dat，没有 Local State / os_crypt.encrypted_key
 *   - 文件格式："QWSG" + 0x01 + ASCII base64 密文（LinuxAuthStorage v1）
 *   - 密钥与加解密由客户端自带的 @qoder/security-guard 原生模块提供：
 *       addon.load(vendor/linux-<arch>/libSecurityGuardSDKDynamic.so)
 *       addon.init('qwenwork')
 *       addon.generateKey('qwenwork', keyId, false)
 *       addon.decrypt('qwenwork', keyId, base64Ciphertext) -> 明文 JSON 字符串
 *       addon.encrypt('qwenwork', keyId, plaintextBuffer) -> { code, data }
 *     keyId = 'auth-' + sha256(JSON.stringify([basename(dirname(file)), basename(file)])).slice(0, 24)
 *
 * 明文只在内存中交给 lib/credentials.js 规范化；本模块不打印、不落盘任何凭据。
 *
 * @module dsh-qwen-connect/linux-keyring
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { QwenAuthError, ErrorCode } from './errors.js';

export const QWSG_MAGIC = Buffer.from('QWSG', 'ascii');
export const QWSG_VERSION = 1;
export const SECURITY_GUARD_BUSINESS_ID = 'qwenwork';
export const LINUX_GUARD_DIR_ENV = 'QWENWORK_SECURITY_GUARD_DIR';
const SUCCESS = 0;
const ALREADY_INIT = 1;

const DEFAULT_GUARD_DIRS = [
  '/opt/apps/QwenWorkCN/resources/app.asar.unpacked/node_modules/@qoder/security-guard',
  '/opt/qwen-work-cn/resources/app.asar.unpacked/node_modules/@qoder/security-guard',
  '/opt/QwenWorkCN/resources/app.asar.unpacked/node_modules/@qoder/security-guard',
];

export function isQwsgAuthFile(raw) {
  return Buffer.isBuffer(raw)
    && raw.length > QWSG_MAGIC.length + 1
    && raw.subarray(0, QWSG_MAGIC.length).equals(QWSG_MAGIC)
    && raw[QWSG_MAGIC.length] === QWSG_VERSION;
}

/** 与客户端 LinuxAuthStorage.keyId 完全一致的派生规则。 */
export function linuxAuthKeyId(filePath) {
  const descriptor = JSON.stringify([path.basename(path.dirname(filePath)), path.basename(filePath)]);
  return 'auth-' + crypto.createHash('sha256').update(descriptor).digest('hex').slice(0, 24);
}

function resolveGuardDir(env = process.env) {
  const explicit = env[LINUX_GUARD_DIR_ENV];
  if (typeof explicit === 'string' && explicit.trim() !== '') return [explicit.trim(), ...DEFAULT_GUARD_DIRS];
  return DEFAULT_GUARD_DIRS;
}

let cachedNative = null;

/** 加载客户端自带的 SecurityGuard 原生模块；失败返回 null（不抛）。 */
export function loadSecurityGuard(env = process.env) {
  if (cachedNative !== null) return cachedNative;
  const require = createRequire(import.meta.url);
  for (const dir of resolveGuardDir(env)) {
    try {
      const nodePath = path.join(dir, 'build', 'Release', 'qoderwork_security_guard.node');
      if (!fs.existsSync(nodePath)) continue;
      const addon = require(nodePath);
      const libPath = path.join(dir, 'vendor', 'linux-' + process.arch, 'libSecurityGuardSDKDynamic.so');
      if (typeof addon.load === 'function' && fs.existsSync(libPath)) {
        if (!addon.load(libPath)) continue;
      }
      const initCode = typeof addon.init === 'function' ? addon.init(SECURITY_GUARD_BUSINESS_ID) : -2;
      if (initCode !== SUCCESS && initCode !== ALREADY_INIT) continue;
      cachedNative = addon;
      return addon;
    } catch {
      /* 该候选不可用：继续下一个 */
    }
  }
  return null;
}

/** 仅供测试注入/清缓存。 */
export function resetSecurityGuardCache() { cachedNative = null; }

function guardError(action, code) {
  return new QwenAuthError(
    ErrorCode.DECRYPT_FAILED,
    'Linux 凭据 SecurityGuard ' + action + ' 失败（code=' + code + '）；请确认千问办公 Linux 客户端已安装且密钥环可用。',
  );
}

function nativeFrom(opts, env) {
  if (opts.native) return opts.native;
  const addon = loadSecurityGuard(env);
  if (!addon) {
    throw new QwenAuthError(
      ErrorCode.UNSUPPORTED_PLATFORM,
      '未找到千问办公 Linux 客户端自带的 SecurityGuard 原生模块；请安装官方 Linux .deb 客户端，'
      + '或通过 ' + LINUX_GUARD_DIR_ENV + ' 指定 @qoder/security-guard 目录；也可改用插件内主动登录。',
    );
  }
  return addon;
}

function ensureKey(addon, keyId) {
  if (typeof addon.generateKey !== 'function') return;
  const code = addon.generateKey(SECURITY_GUARD_BUSINESS_ID, keyId, false);
  if (code !== SUCCESS && code !== ALREADY_INIT) throw guardError('generateKey', code);
}

/** 解密 Linux auth-v2.dat 的 QWSG 载荷，返回明文 JSON 字符串。 */
export function decryptQwsgAuthFile(filePath, opts = {}) {
  const raw = fs.readFileSync(filePath);
  if (!isQwsgAuthFile(raw)) {
    throw new QwenAuthError(ErrorCode.CREDENTIALS_MALFORMED, '凭据文件不是 QWSG v1 格式：' + filePath);
  }
  const addon = nativeFrom(opts, opts.env ?? process.env);
  const keyId = linuxAuthKeyId(filePath);
  ensureKey(addon, keyId);
  const res = addon.decrypt(SECURITY_GUARD_BUSINESS_ID, keyId, raw.toString('utf8', QWSG_MAGIC.length + 1));
  if (!res || res.code !== SUCCESS || (typeof res.data !== 'string' && !Buffer.isBuffer(res.data))) {
    throw guardError('decrypt', res?.code);
  }
  return Buffer.isBuffer(res.data) ? res.data.toString('utf8') : res.data;
}

/** 按 QWSG v1 格式加密（供刷新回写与测试构造 fixture）。 */
export function encryptQwsgAuthPayload(filePath, plaintext, opts = {}) {
  const addon = nativeFrom(opts, opts.env ?? process.env);
  const keyId = linuxAuthKeyId(filePath);
  ensureKey(addon, keyId);
  const res = addon.encrypt(SECURITY_GUARD_BUSINESS_ID, keyId, Buffer.from(plaintext, 'utf8'));
  if (!res || res.code !== SUCCESS || !res.data) {
    throw guardError('encrypt', res?.code);
  }
  const cipherText = Buffer.isBuffer(res.data) ? res.data.toString('ascii') : String(res.data);
  return Buffer.concat([QWSG_MAGIC, Buffer.from([QWSG_VERSION]), Buffer.from(cipherText, 'ascii')]);
}
