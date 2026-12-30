<p align="center"><img src="./icon.svg" alt="DSH Qwen Connect" width="88" height="88" /></p>

<h1 align="center">DSH Qwen Connect</h1>

<p align="center">Use QwenWork models inside DeepSeek Harness.</p>

<p align="center">China edition · International edition · Enterprise VPC<br/>Multi-protocol streaming · Model management</p>

---

English | [中文](README.zh.md)

[![DSH](https://img.shields.io/badge/DSH-0.2.3%2B-4d6bfe?style=flat-square)](https://github.com/deepseek-ai/deepseek-harness)

## Compatibility

| Item | Value |
|---|---|
| DSH (`engines.dsh`) | `>=0.2.3` |
| Verified DSH | `0.4.0-rc.2` |
| Node.js | `^22.19.0 \|\| >=24.0.0` |

## Introduction

DSH Qwen Connect is a model-access plugin for AI coding workflows (`@xiao-hans/dsh-qwen-connect`). This repository is the Linux adaptation fork of [xiao-hans/dsh-qwen-connect](https://github.com/xiao-hans/dsh-qwen-connect): it preserves the upstream protocol and multi-site capabilities while adding Linux desktop credential reuse and XDG path support. After signing in with an authorized QwenWork account, you can select models, send messages, and execute tool calls in DSH.

## Features

- Dual-site access: China, International, and enterprise-dedicated gateways.
- Flexible sign-in: reuse your desktop sign-in state, or sign in via browser, enterprise domain, or PAT; supports personal and enterprise identity switching.
- Dynamic model catalog: model capabilities, thinking levels, favorites, and enable/disable management update with the account catalog.
- Four protocol adapters: Anthropic Messages, OpenAI Chat, Responses, and Gemini, with streaming output, multi-turn conversations, tool calls, and available image input.
- Account and connection maintenance: credits and wallet readings, stall guard, per-model rate limits, and timeout handling.

## Quick start

Requires Node.js `^22.19.0 || >=24.0.0`. The plugin has zero runtime dependencies; host capabilities are declared through `peerDependencies`.

```bash
# Install from this Linux adaptation fork
dsh plugin add github:DraDai/dsh-qwen-connect

# Or install the upstream npm package (explicit version)
dsh plugin add "@xiao-hans/dsh-qwen-connect@0.4.3"

# Or add / upgrade inside an existing DSH profile directory
pnpm add "@xiao-hans/dsh-qwen-connect@0.4.3" --registry=https://registry.npmjs.org
```

**Fully restart DSH** after installing or upgrading. For more deployment and troubleshooting details, see the [installation notes](./安装说明.md) (Chinese) and [docs/DETAIL.md](./docs/DETAIL.md).

## Sign-in methods

1. **Automatic desktop app reuse (Windows / Linux)**: when QwenWork is installed and signed in locally, the plugin decrypts and reads the sign-in state on demand; it is kept in memory only and never copies or modifies the original `auth-v2.dat`.
   - Windows: `%APPDATA%\QwenWorkCN`, unlocking the master key through DPAPI.
   - Linux: `$XDG_CONFIG_HOME/QwenWorkCN` (default `~/.config/QwenWorkCN`); reads `auth-v2.dat` in the `QWSG` v1 format and decrypts it with the client's bundled `@qoder/security-guard` native module. `Local State` is not required.
2. **In-plugin sign-in (cross-platform)**: when the desktop app is not installed, the keyring is unavailable, or you turn off desktop reuse, you can sign in through browser PKCE redirect, an enterprise-dedicated domain, or a PAT. Credentials are managed by DSH `ctx.credentials`.
3. **Sign out and reuse again**: signing out of the plugin pauses automatic desktop sign-in reuse so you do not stay signed in after signing out. The settings card provides a one-click entry to reuse the local app again.

## Settings card and model management

- **Dual-site switch and identity panel**: shows the current sign-in source, account and enterprise identity, remaining credits / wallet pools, gateway latency, and success rate.
- **Model preferences**: pin a preferred model and disable / enable models individually. Disabling only hides a model from the picker while keeping exact resolution for compatibility with historical sessions.
- **Stall guard switch**: toggles the `agent/turn-stopping` auto-resume guard without unloading listeners.
- **Security boundary**: status, settings, and refresh routes enforce strict authentication by host version (DSH 0.3 checks `peer.principal.kind === 'owner'`; 0.2.2 falls back to loopback / forwarding checks). All responses and diagnostic snapshots are redacted for JWT / Bearer / tokens before sending.

## Architecture overview

```text
DSH / host LlmAdapter
  └─ QwenWorkMaasAdapter (lib/maas-adapter.js)
       ├─ SiteRuntime (lib/site-runtime.js)        China / International site isolation
       ├─ SiteAuthManager (lib/site-auth.js)       Multi-source auth, identity switching, logout generation protection
       ├─ SiteCatalog (lib/maas-catalog.js)        chat-modes-v2 dynamic catalog and thinking-level resolution
       ├─ MaasSessionBroker (lib/maas-session.js)  Session exchange, single-flight, cross-account isolation
       ├─ ModelGateway (lib/maas-gateway.js)       Bounded SSE parsing, watchdog, request-header deduplication
       └─ Four protocol drivers (lib/maas-drivers.js)  Anthropic / Chat / Responses / Gemini
```

In addition, `lib/chat-shim.js` / `lib/signer-session.js` and `research/wasm.bin` (the signing WASM module, shipped with the package) are kept for compatibility scenarios.

## Known upstream constraints

Please use only your own account or an authorized enterprise account, in accordance with the actual account permissions and terms of service.

- Some models do not return for a long time on highly repetitive long inputs; the plugin enables output limits and stream idle timeout protection by default.
- Some early gateway versions ignore the thinking-disable field; for models exposing `thinking_policy` or `reasoning_config.efforts`, the adapter exposes and narrows thinking levels strictly according to upstream declarations.
- Enterprise VPC gateways strictly allowlist `anthropic-beta`; the plugin sends only the accepted `interleaved-thinking-2025-05-14` and passes thinking effort through `body.output_config.effort`.
- See [docs/已知上游边界.md](./docs/已知上游边界.md) for more details (Chinese).

## Development and testing

```bash
npm test                               # Run test/unit/*.test.mjs
node tools/client-load-check.mjs       # Client module loading and slot checks
node tools/client-render-check.mjs     # Settings card SSR and interaction state-machine checks
node tools/host-load-check.mjs         # Host entry load-safety checks
node tools/apply-check.mjs             # Dual-site provider registration contract checks
node tools/seam-failure-check.mjs      # Credential seam failure-path checks
node tools/perf-budget-check.mjs       # Performance budget, rollback switch, and static architecture guards
node tools/check-upstream-contract.mjs # Static upstream contract drift detection
node tools/package-plugin.mjs          # Rebuild dist/ artifacts
```

## License

MIT, see [LICENSE](./LICENSE).
