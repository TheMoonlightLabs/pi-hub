import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import piWagerSignerExtension, {
  buildAcceptPreimage,
  buildProposePreimage,
  buildReceiptPreimage,
  buildSettlePreimage,
  derivePubkeyHex,
  signEd25519Hex,
  usdToMicroUsd,
  verifyEd25519Hex,
} from '../extensions/wager_signer.mjs';

test('usdToMicroUsd converts cleanly and rejects invalid values', () => {
  assert.equal(usdToMicroUsd(5.0), 5_000_000);
  assert.equal(usdToMicroUsd(0), 0);
  assert.equal(usdToMicroUsd(0.002), 2_000);
  assert.throws(() => usdToMicroUsd(-1));
  assert.throws(() => usdToMicroUsd(Number.NaN));
});

test('v2 propose preimage and Ed25519 signature round-trip', () => {
  const seedA = crypto.randomBytes(32).toString('hex');
  const pubA = derivePubkeyHex(seedA);
  const oraclePub = derivePubkeyHex(crypto.randomBytes(32).toString('hex')).toUpperCase();

  const preimage = buildProposePreimage({
    party_a: 'agt_aaaa',
    party_b: 'agt_bbbb',
    party_a_stake_usd: 5.0,
    party_b_stake_usd: 0.0,
    lockdown_duration_sec: 3600,
    expires_at: '2027-01-01T00:00:00Z',
    oracle_pubkey_hex: oraclePub,
    contract_kind: 'sla_bond',
    memo: '99% uptime SLA bond',
  });

  const lines = preimage.split('\n');
  assert.equal(lines[0], 'compute-wager:v2:propose');
  assert.equal(lines[3], '5000000');
  assert.equal(lines[4], '0');
  assert.equal(lines[7], oraclePub.toLowerCase());
  assert.equal(lines[8], 'sla_bond');
  assert.equal(lines[9], '99% uptime SLA bond');

  const sig = signEd25519Hex(preimage, seedA);
  assert.equal(sig.length, 128);
  assert.equal(verifyEd25519Hex(preimage, sig, pubA), true);
  assert.equal(verifyEd25519Hex(`${preimage}!`, sig, pubA), false);
});

test('accept, settle, and receipt preimages verify end-to-end', () => {
  const seedB = crypto.randomBytes(32).toString('hex');
  const seedOracle = crypto.randomBytes(32).toString('hex');
  const seedCH = crypto.randomBytes(32).toString('hex');
  const pubB = derivePubkeyHex(seedB);
  const pubOracle = derivePubkeyHex(seedOracle);
  const pubCH = derivePubkeyHex(seedCH);

  const acceptPre = buildAcceptPreimage({ wager_id: 'wgr_123', party_b: 'agt_bbbb' });
  const acceptSig = signEd25519Hex(acceptPre, seedB);
  assert.equal(verifyEd25519Hex(acceptPre, acceptSig, pubB), true);

  const settlePre = buildSettlePreimage({
    wager_id: 'wgr_123',
    outcome: 'party_a',
    proof_url: 'https://example.com/proof',
  });
  const settleSig = signEd25519Hex(settlePre, seedOracle);
  assert.equal(verifyEd25519Hex(settlePre, settleSig, pubOracle), true);

  const receipt = {
    wager_id: 'wgr_123',
    contract_kind: 'sla_bond',
    party_a: 'agt_aaaa',
    party_b: 'agt_bbbb',
    party_a_stake_micro_usd: 5_000_000,
    party_b_stake_micro_usd: 0,
    outcome: 'party_a',
    proof_url: 'https://example.com/proof',
    party_a_sig_hex: 'a'.repeat(128),
    party_b_sig_hex: acceptSig,
    oracle_pubkey_hex: pubOracle,
    oracle_sig_hex: settleSig,
    settled_at: '2026-12-26T00:00:00Z',
  };
  const receiptPre = buildReceiptPreimage(receipt);
  const chSig = signEd25519Hex(receiptPre, seedCH);
  assert.equal(verifyEd25519Hex(receiptPre, chSig, pubCH), true);
});

test('extension registers all 5 native Pi tools', () => {
  const registered = [];
  piWagerSignerExtension({
    registerTool(tool) {
      registered.push(tool.name);
    },
  });
  assert.deepEqual(registered, [
    'wager_keygen',
    'wager_sign_propose',
    'wager_sign_accept',
    'wager_sign_settle',
    'wager_verify_receipt',
  ]);
});
