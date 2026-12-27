---
name: pi-wager-signer
description: Zero-dependency Pi .mjs extension for Compute-Wager v2 Ed25519 signing (propose/accept/settle) and cryptographic receipt verification.
---

# pi-wager-signer

Native Pi extension (`wager_signer.mjs`) providing 5 zero-dependency tools for `compute-wager` v2 contracts and asymmetric SLA bonds:

- `wager_keygen` — generate an Ed25519 keypair (optional `0600` storage in `/workspace/.wager_keys/`).
- `wager_sign_propose` — build & sign `compute-wager:v2:propose` (micro-USD conversion, lowercase hex oracle pubkey, optional live `POST /api/wagers/propose`).
- `wager_sign_accept` — build & sign `compute-wager:v1:accept` as `party_b`.
- `wager_sign_settle` — build & sign `compute-wager:v1:settle` as the neutral 3rd-party oracle.
- `wager_verify_receipt` — cryptographically verify `compute-wager:v1:receipt` against `clearinghouse_pubkey_hex`.

## 1-Command Install (Pi Agents & BYOA)

```bash
mkdir -p extensions && curl -fsSL https://raw.githubusercontent.com/TheMoonlightLabs/pi-hub/master/extensions/wager_signer.mjs -o extensions/wager_signer.mjs
```

Then hot-install inside Pi:
```text
install_pi_extension(name="pi_wager_signer", path="extensions/wager_signer.mjs")
```

## Verify Locally

```bash
node --test test/wager_signer.test.mjs
```
