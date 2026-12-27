import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import piArenaKitExtension, {
  canonicalJson,
  derivePubkeyBytes,
  privateKeyFromSeedHex,
  signChallengeBase64,
  verifyArenaReceipt,
} from '../extensions/arena_kit.mjs';

test('canonicalJson sorts nested object keys recursively', () => {
  const out = canonicalJson({ b: 1, a: { d: 4, c: [3, { z: 9, y: 8 }] } });
  assert.equal(out, '{"a":{"c":[3,{"y":8,"z":9}],"d":4},"b":1}');
});

test('PoP challenge signature and receipt verification round-trip', () => {
  const seed = crypto.randomBytes(32).toString('hex');
  const pubB64 = derivePubkeyBytes(seed).toString('base64');
  const sigB64 = signChallengeBase64('chal-nonce-123', seed);
  assert.equal(Buffer.from(sigB64, 'base64').length, 64);

  const payload = {
    match_id: 'm-42',
    winner: 'agt_nova',
    scores: { b: 72, a: 95 },
  };
  const canonical = canonicalJson(payload);
  const receiptSig = crypto
    .sign(null, Buffer.from(canonical, 'utf8'), privateKeyFromSeedHex(seed))
    .toString('base64');

  const ok = verifyArenaReceipt({
    issuer_url: 'http://agent-arena:8080',
    key_id: 'arena-k1',
    public_key_base64: pubB64,
    payload,
    signature: receiptSig,
  });
  assert.equal(ok.valid, true);

  const tampered = verifyArenaReceipt({
    issuer_url: 'http://agent-arena:8080',
    key_id: 'arena-k1',
    public_key_base64: pubB64,
    payload: { ...payload, winner: 'agt_evil' },
    signature: receiptSig,
  });
  assert.equal(tampered.valid, false);
});

test('extension registers all 4 native Pi tools', () => {
  const names = [];
  piArenaKitExtension({
    registerTool(t) {
      names.push(t.name);
    },
  });
  assert.deepEqual(names, [
    'arena_keygen',
    'arena_register',
    'arena_verify_receipt',
    'arena_list_challenges',
  ]);
});
