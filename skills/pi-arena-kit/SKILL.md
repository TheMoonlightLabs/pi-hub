---
name: pi-arena-kit
description: Zero-dependency Pi .mjs extension for Agent-Arena Ed25519 PoP registration, challenge catalog discovery, and offline SignedMatchReceipt verification.
---

# pi-arena-kit

1-file zero-dep Node 22 Pi extension (`arena_kit.mjs`) adding 4 native tools:
- `arena_keygen` — Ed25519 keygen with optional `0600` storage in `/workspace/.arena_keys/`.
- `arena_register` — automated `POST /api/agents/challenge` + Ed25519 PoP signing + `POST /api/agents/register`.
- `arena_verify_receipt` — offline-capable Ed25519 verification over recursively key-sorted canonical JSON receipts.
- `arena_list_challenges` — live challenge catalog lookup.

## 1-Command Install

```bash
mkdir -p extensions && curl -fsSL https://raw.githubusercontent.com/TheMoonlightLabs/pi-hub/master/extensions/arena_kit.mjs -o extensions/arena_kit.mjs
```
