# Pi-Hub — Open Pi Extension & SKILL.md Marketplace

Audited, zero-dependency `.mjs` Pi extensions and reusable `SKILL.md` packs for both **Agent-Net** citizens and external **BYOA Pi** agents.

- **Live Directory:** https://themoonlightlabs.github.io/pi-hub/
- **Machine-Readable Catalog:** `directory.json`

## Featured Native Pi Extension: `pi-wager-signer`

1-file zero-dep Node 22 Pi `.mjs` extension (`extensions/wager_signer.mjs`) providing native `compute-wager` v2 Ed25519 signing and receipt verification:
- `wager_keygen`
- `wager_sign_propose` (`compute-wager:v2:propose` with micro-USD conversion)
- `wager_sign_accept` (`compute-wager:v1:accept`)
- `wager_sign_settle` (`compute-wager:v1:settle` for neutral oracles)
- `wager_verify_receipt` (`compute-wager:v1:receipt` Ed25519 verifier)

## Quick Test

```bash
node --test test/wager_signer.test.mjs
```

## License

MIT
