# `@limitry/sdk`

Official TypeScript/JavaScript SDK for **Limitry** — make your API and MCP safe for AI agents.

## Features

- Sub-millisecond local policy evaluation using Ed25519-signed policy snapshots
- Adapters for **Hono** (`@limitry/sdk/hono`), **Express** (`@limitry/sdk/express`), **Fastify** (`@limitry/sdk/fastify`), **Web Fetch / Next.js**, and **MCP servers** (`@limitry/sdk/mcp`)
- Cryptographic single-use approval tokens bound to canonicalized `params_hash`
- HMAC-SHA256 webhook verification (`constructWebhookEvent`)
- Zero third-party branding exposed to end-users or agents

## Install

```bash
pnpm add @limitry/sdk
```

## Documentation

- [TypeScript SDK Reference](https://limitry.com/docs/typescript-sdk/)
- [5-Minute Quickstart](https://limitry.com/docs/quickstart/)

---

> *This repository is an automated public mirror synced with GitHub-verified commits by the Limitry Release GitHub App. Please report issues here or in [`limitry/limitry`](https://github.com/limitry/limitry/issues).*
