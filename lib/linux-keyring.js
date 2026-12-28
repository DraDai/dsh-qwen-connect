/**
 * Linux 桌面凭据主密钥解析。
 *
 * 千问办公 Linux 桌面端存在官方 DEB 包（x64 / ARM64，glibc >= 2.28）。
 * 本机 `userData` 遵循 XDG：`$XDG_CONFIG_HOME/QwenWorkCN`（默认 `~/.config/QwenWorkCN`）。
 * `Local State` 的 `os_crypt.encrypted_key` 在 Linux 上不再由 Windows DPAPI 保护，
 * 而是由 Electron safeStorage（libsecret / Secret Service）或 Chromium 的静态
 * `peanuts` 派生密钥保护。本模块只负责把密文还原成 16/32 字节 AES 主密钥，
 * 明文的 `auth-v2.dat` 仍由 `lib/credentials.js` 统一解密，绝不在此落盘。
 *
 * 解析优先级：
 *   1. `QWENWORK_LINUX_MASTER_KEY`（base64 或 hex，16/32 字节）：显式提供，便于
 *      无图形会话或自定义密钥环时使用；
 *   2. `secret-tool lookup`（GNOME Keyring / KWallet 等 Secret Service）：查询
 *      `QwenWorkCN` / `qwenwork` 的常见 application 属性；
 *   3. `peanuts` 前缀 blob：Chromium Linux 静态盐派生（PBKDF2-HMAC-SHA1，
 *      password='peanuts'，salt='saltysalt'，1 轮，16 字节）；
 *   4. 全部不可用 → 抛 `UNSUPPORTED_PLATFORM`，引导使用插件内主动登录。
 *
 * 说明：秘钥环属性名随桌面环境变化；未在本机实际安装千问办公 Linux 客户端
 * 验证的属性组合会在错误提示里明确说明，不会伪造解密成功。
 *
 * @module dsh-qwen-connect/linux-keyring
 */

import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { QwenAuthError, ErrorCode } from './errors.js';

export const LINUX_MASTER_KEY_ENV = 'QWENWORK_LINUX_MASTER_KEY';
export const PEANUTS_PREFIX = Buffer.from('peanuts', 'ascii');
const SECRET_TOOL_TIMEOUT_MS = 3000;
const SECRET_TOOL_APPLICATIONS = ['QwenWorkCN', 'QwenWork', 'qwenwork', 'qwenworkcn'];

/** Chromium Linux 静态派生密钥（AES-128-CBC / 16 字节）。 */
export function derivePeanutsKey() {
  return crypto.pbkdf2Sync('peanuts', 'saltysalt', 1, 16, 'sha1');
}

function decodeKeyMaterial(value) {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (trimmed === '') return null;
  let buf = null;
  if (/^[0-9a-fA-F]+$/.test(trimmed) && trimmed.length % 2 === 0) {
    buf = Buffer.from(trimmed, 'hex');
  } else {
    buf = Buffer.from(trimmed, 'base64');
  }
  return buf && (buf.length === 16 || buf.length === 32) ? buf : null;
}

function secretToolLookup(application, env) {
  const res = spawnSync('secret-tool', ['lookup', 'application', application], {
    env,
    timeout: SECRET_TOOL_TIMEOUT_MS,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'ignore'],
  });
  if (res.error || res.status !== 0) return null;
  return decodeKeyMaterial(res.stdout);
}

/**
 * 把 `Local State` 的 `os_crypt.encrypted_key` 解成 Linux AES 主密钥。
 *
 * @param {string} encryptedKeyB64
 * @param {{ env?: NodeJS.ProcessEnv, lookup?: (application: string) => Buffer | null }} [opts]
 * @returns {{ key: Buffer, mode: 'env-key' | 'libsecret' | 'peanuts' }}
 */
export function resolveLinuxMasterKey(encryptedKeyB64, opts = {}) {
  if (typeof encryptedKeyB64 !== 'string' || encryptedKeyB64.length === 0) {
    throw new QwenAuthError(
      ErrorCode.CREDENTIALS_MALFORMED,
      'Local State 中缺少 os_crypt.encrypted_key。',
    );
  }
  let decoded;
  try {
    decoded = Buffer.from(encryptedKeyB64, 'base64');
  } catch (cause) {
    throw new QwenAuthError(ErrorCode.CREDENTIALS_MALFORMED, 'os_crypt.encrypted_key 不是合法 base64。', { cause });
  }
  if (decoded.length === 0) {
    throw new QwenAuthError(ErrorCode.CREDENTIALS_MALFORMED, 'os_crypt.encrypted_key 解码后为空。');
  }

  const env = opts.env ?? process.env;
  const explicit = decodeKeyMaterial(env[LINUX_MASTER_KEY_ENV]);
  if (explicit) return { key: explicit, mode: 'env-key' };

  const lookup = typeof opts.lookup === 'function'
    ? opts.lookup
    : (application) => secretToolLookup(application, env);
  for (const application of SECRET_TOOL_APPLICATIONS) {
    const key = lookup(application);
    if (key) return { key, mode: 'libsecret' };
  }

  if (decoded.subarray(0, PEANUTS_PREFIX.length).equals(PEANUTS_PREFIX)) {
    const rest = decoded.subarray(PEANUTS_PREFIX.length);
    if (rest.length === 16) return { key: rest, mode: 'peanuts' };
    if (rest.length === 32) return { key: rest, mode: 'peanuts' };
    // Chromium 旧版："peanuts" + AES-128-CBC(32 字节密钥, key=PBKDF2('peanuts'), iv=16 空格)
    if (rest.length >= 32 && rest.length % 16 === 0) {
      const decipher = crypto.createDecipheriv('aes-128-cbc', derivePeanutsKey(), Buffer.alloc(16, 0x20));
      try {
        const key = Buffer.concat([decipher.update(rest), decipher.final()]);
        if (key.length === 16 || key.length === 32) return { key, mode: 'peanuts' };
      } catch {
        /* 不是该格式：继续走明确报错 */
      }
    }
  }

  throw new QwenAuthError(
    ErrorCode.UNSUPPORTED_PLATFORM,
    'Linux 桌面凭据解密需要 Secret Service（gnome-keyring / secret-tool）、「peanuts」格式密钥，' +
    `或显式设置 ${LINUX_MASTER_KEY_ENV}（16/32 字节 base64 或 hex）；` +
    '若当前桌面环境未提供密钥环，请改用插件内主动登录（浏览器 PKCE / 企业域名 / PAT）。',
  );
}
