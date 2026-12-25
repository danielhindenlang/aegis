# AEGIS — Core (Open Source)

Local-first AI workspace for Windows, built with Tauri 2, React/TypeScript and Rust.
This repository is the **open-source core** of AEGIS, licensed under **Apache-2.0**.

## What the core does

- Native Ollama model discovery and chat; cloud providers (OpenAI Responses API,
  Anthropic Messages API) through the Rust backend, never directly from the UI.
- AUTO routing that prefers an available local model.
- **Fail-closed egress governance**: a preview → one-time-token → send gate, with a
  tamper-evident, hash-chained audit log.
- Content classification markings with a routing policy, air-gap profile, encrypted
  at-rest notes, user roles (RBAC) and optional OIDC/SSO configuration.
- API keys stored in the OS credential vault; the frontend receives status only.

## Open-core model

The commercial **Pro** (governance reporting, proof-ledger, SIEM export) and **Defense**
(VS-NfD) editions are **not** part of this repository. The core compiles and runs without
them. The build-time edition boundary is documented in [`docs/OPEN-CORE-BUILD.md`](docs/OPEN-CORE-BUILD.md).

## Build

Prerequisites: Rust 1.98.1, Node 22.x.

```
npm ci
npm run tauri dev      # run the core locally
npm run tauri build    # produce a package
```

The default build is the core (no paid features). `cargo build` in `src-tauri/` builds the
Rust side; `cargo test` runs the test suite; `npx tsc --noEmit` type-checks the frontend.

## Security boundaries

Cloud requests are made by native commands, never directly from React. Provider IDs are
allowlisted; API keys are stored through the native OS credential vault and are not returned
to the frontend, logs or source control. Developer workspace commands are restricted to
explicitly selected workspace roots and allowlisted operations.

## Note

The Rust crate is historically named `daniels-ai-workshop`; the product/repository name is
AEGIS. Licensed under Apache-2.0 (see `LICENSE`).
