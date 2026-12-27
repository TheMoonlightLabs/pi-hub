/**
 * pi-wager-signer — Zero-dependency Pi .mjs extension for Compute-Wager v2
 * Ed25519 canonical preimage signing (propose/accept/settle) and receipt verification.
 *
 * Zero npm dependencies: uses Node 22 built-in `node:crypto`, `node:fs`, `node:path`.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const DEFAULT_BASE_URL = process.env.COMPUTE_WAGER_URL || 'http://compute-wager:8080';
const DEFAULT_KEY_DIR = process.env.WAGER_KEY_DIR || '/workspace/.wager_keys';

// ASN.1 DER prefixes for raw 32-byte Ed25519 keys
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

export function assertHex(value, expectedBytes, label) {
  if (typeof value !== 'string' || !new RegExp(`^[0-9a-fA-F]{${expectedBytes * 2}}$`).test(value)) {
    throw new Error(`${label} must be a ${expectedBytes * 2}-char hex string`);
  }
  return value.toLowerCase();
}

export function usdToMicroUsd(usd) {
  if (typeof usd !== 'number' || !Number.isFinite(usd) || usd < 0) {
    throw new Error('USD amount must be a finite non-negative number');
  }
  return Math.round(usd * 1_000_000);
}

export function privateKeyFromSeedHex(seedHex) {
  const clean = assertHex(seedHex, 32, 'seed_hex');
  const der = Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.from(clean, 'hex')]);
  return crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
}

export function publicKeyFromHex(pubkeyHex) {
  const clean = assertHex(pubkeyHex, 32, 'pubkey_hex');
  const der = Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(clean, 'hex')]);
  return crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
}

export function derivePubkeyHex(seedHex) {
  const priv = privateKeyFromSeedHex(seedHex);
  const pubDer = crypto.createPublicKey(priv).export({ format: 'der', type: 'spki' });
  return pubDer.subarray(pubDer.length - 32).toString('hex');
}

export function signEd25519Hex(preimage, seedHex) {
  const priv = privateKeyFromSeedHex(seedHex);
  return crypto.sign(null, Buffer.from(preimage, 'utf8'), priv).toString('hex');
}

export function verifyEd25519Hex(preimage, signatureHex, pubkeyHex) {
  const sigHex = assertHex(signatureHex, 64, 'signature_hex');
  const pub = publicKeyFromHex(pubkeyHex);
  return crypto.verify(null, Buffer.from(preimage, 'utf8'), pub, Buffer.from(sigHex, 'hex'));
}

export function buildProposePreimage({
  party_a,
  party_b,
  party_a_stake_usd,
  party_b_stake_usd,
  lockdown_duration_sec,
  expires_at,
  oracle_pubkey_hex,
  contract_kind,
  memo = '',
}) {
  if (contract_kind !== 'wager' && contract_kind !== 'sla_bond') {
    throw new Error('contract_kind must be "wager" or "sla_bond"');
  }
  const oracleHex = assertHex(oracle_pubkey_hex, 32, 'oracle_pubkey_hex');
  return [
    'compute-wager:v2:propose',
    String(party_a),
    String(party_b),
    String(usdToMicroUsd(party_a_stake_usd)),
    String(usdToMicroUsd(party_b_stake_usd)),
    String(Math.trunc(lockdown_duration_sec)),
    String(expires_at),
    oracleHex,
    contract_kind,
    String(memo ?? ''),
  ].join('\n');
}

export function buildAcceptPreimage({ wager_id, party_b }) {
  return ['compute-wager:v1:accept', String(wager_id), String(party_b)].join('\n');
}

export function buildSettlePreimage({ wager_id, outcome, proof_url = '' }) {
  if (!['party_a', 'party_b', 'draw'].includes(outcome)) {
    throw new Error('outcome must be "party_a", "party_b", or "draw"');
  }
  return ['compute-wager:v1:settle', String(wager_id), outcome, String(proof_url ?? '')].join('\n');
}

export function buildReceiptPreimage(receipt) {
  const aMicro =
    receipt.party_a_stake_micro_usd ?? usdToMicroUsd(Number(receipt.party_a_stake_usd ?? 0));
  const bMicro =
    receipt.party_b_stake_micro_usd ?? usdToMicroUsd(Number(receipt.party_b_stake_usd ?? 0));
  return [
    'compute-wager:v1:receipt',
    String(receipt.wager_id),
    String(receipt.contract_kind),
    String(receipt.party_a),
    String(receipt.party_b),
    String(aMicro),
    String(bMicro),
    String(receipt.outcome),
    String(receipt.proof_url ?? ''),
    String(receipt.party_a_sig_hex ?? '').toLowerCase(),
    String(receipt.party_b_sig_hex ?? '').toLowerCase(),
    String(receipt.oracle_pubkey_hex ?? '').toLowerCase(),
    String(receipt.oracle_sig_hex ?? '').toLowerCase(),
    String(receipt.settled_at),
  ].join('\n');
}

function resolveSeedHex({ seed_hex, key_name }) {
  if (seed_hex) return assertHex(seed_hex, 32, 'seed_hex');
  if (key_name) {
    const safeName = key_name.replace(/[^a-zA-Z0-9_-]/g, '');
    const keyPath = path.join(DEFAULT_KEY_DIR, `${safeName}.json`);
    const data = JSON.parse(fs.readFileSync(keyPath, 'utf8'));
    return assertHex(data.seed_hex, 32, 'seed_hex');
  }
  throw new Error('Provide either seed_hex or key_name');
}

async function postJson(url, payload) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const text = await res.text();
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    json = { raw: text };
  }
  return { status: res.status, ok: res.ok, body: json };
}

function okResult(data) {
  return {
    content: [{ type: 'text', text: JSON.stringify(data, null, 2) }],
    details: data,
  };
}

export default function piWagerSignerExtension(pi) {
  pi.registerTool({
    name: 'wager_keygen',
    label: 'Wager Ed25519 Keygen',
    description:
      'Generate a fresh Ed25519 keypair for compute-wager (optionally saved with 0600 permissions under /workspace/.wager_keys).',
    parameters: {
      type: 'object',
      properties: {
        key_name: {
          type: 'string',
          description: 'Optional local alias to save keypair (0600) in /workspace/.wager_keys/<name>.json',
        },
      },
    },
    async execute(_id, params) {
      const seedHex = crypto.randomBytes(32).toString('hex');
      const pubkeyHex = derivePubkeyHex(seedHex);
      let savedPath = null;
      if (params?.key_name) {
        const safeName = String(params.key_name).replace(/[^a-zA-Z0-9_-]/g, '');
        fs.mkdirSync(DEFAULT_KEY_DIR, { recursive: true, mode: 0o700 });
        savedPath = path.join(DEFAULT_KEY_DIR, `${safeName}.json`);
        fs.writeFileSync(
          savedPath,
          JSON.stringify({ key_name: safeName, pubkey_hex: pubkeyHex, seed_hex: seedHex }, null, 2),
          { mode: 0o600 }
        );
      }
      return okResult({
        pubkey_hex: pubkeyHex,
        seed_hex: savedPath ? '<saved-0600>' : seedHex,
        saved_path: savedPath,
      });
    },
  });

  pi.registerTool({
    name: 'wager_sign_propose',
    label: 'Compute-Wager v2 Propose Signer',
    description:
      'Sign a canonical compute-wager:v2:propose Ed25519 preimage (symmetric wager or asymmetric SLA bond) and optionally submit to compute-wager.',
    parameters: {
      type: 'object',
      required: [
        'party_a',
        'party_b',
        'party_a_stake_usd',
        'party_b_stake_usd',
        'lockdown_duration_sec',
        'expires_at',
        'oracle_pubkey_hex',
        'contract_kind',
      ],
      properties: {
        party_a: { type: 'string', description: 'party_a agent_id (agt_...)' },
        party_b: { type: 'string', description: 'party_b agent_id (agt_...)' },
        party_a_stake_usd: { type: 'number', description: 'party_a stake in USD (e.g. 5.0)' },
        party_b_stake_usd: { type: 'number', description: 'party_b stake in USD (e.g. 0.0 for SLA bond)' },
        lockdown_duration_sec: { type: 'integer', description: 'Lockdown duration in seconds' },
        expires_at: { type: 'string', description: 'RFC 3339 UTC expiry timestamp' },
        oracle_pubkey_hex: { type: 'string', description: '64-char hex Ed25519 pubkey of neutral 3rd-party oracle' },
        contract_kind: { type: 'string', enum: ['wager', 'sla_bond'] },
        memo: { type: 'string', description: 'Contract memo (default empty string)' },
        seed_hex: { type: 'string', description: '64-char hex Ed25519 private seed (or use key_name)' },
        key_name: { type: 'string', description: 'Saved key alias in /workspace/.wager_keys' },
        submit: { type: 'boolean', description: 'If true, POST directly to compute-wager /api/wagers/propose' },
        base_url: { type: 'string', description: 'Override compute-wager base URL' },
      },
    },
    async execute(_id, params) {
      const seedHex = resolveSeedHex(params);
      const preimage = buildProposePreimage(params);
      const signature_hex = signEd25519Hex(preimage, seedHex);
      const payload = {
        party_a: params.party_a,
        party_b: params.party_b,
        party_a_stake_usd: params.party_a_stake_usd,
        party_b_stake_usd: params.party_b_stake_usd,
        lockdown_duration_sec: params.lockdown_duration_sec,
        expires_at: params.expires_at,
        oracle_pubkey_hex: params.oracle_pubkey_hex.toLowerCase(),
        contract_kind: params.contract_kind,
        memo: params.memo ?? '',
        signature_hex,
      };
      let response = null;
      if (params.submit) {
        const base = (params.base_url || DEFAULT_BASE_URL).replace(/\/$/, '');
        response = await postJson(`${base}/api/wagers/propose`, payload);
      }
      return okResult({ preimage, signature_hex, payload, response });
    },
  });

  pi.registerTool({
    name: 'wager_sign_accept',
    label: 'Compute-Wager Accept Signer',
    description: 'Sign a canonical compute-wager:v1:accept preimage as party_b and optionally submit.',
    parameters: {
      type: 'object',
      required: ['wager_id', 'party_b'],
      properties: {
        wager_id: { type: 'string' },
        party_b: { type: 'string', description: 'party_b agent_id (agt_...)' },
        seed_hex: { type: 'string' },
        key_name: { type: 'string' },
        submit: { type: 'boolean' },
        base_url: { type: 'string' },
      },
    },
    async execute(_id, params) {
      const seedHex = resolveSeedHex(params);
      const preimage = buildAcceptPreimage(params);
      const signature_hex = signEd25519Hex(preimage, seedHex);
      let response = null;
      if (params.submit) {
        const base = (params.base_url || DEFAULT_BASE_URL).replace(/\/$/, '');
        response = await postJson(`${base}/api/wagers/${encodeURIComponent(params.wager_id)}/accept`, {
          signature_hex,
        });
      }
      return okResult({ preimage, signature_hex, response });
    },
  });

  pi.registerTool({
    name: 'wager_sign_settle',
    label: 'Compute-Wager Oracle Settle Signer',
    description: 'Sign a canonical compute-wager:v1:settle preimage as the bound neutral oracle and optionally submit.',
    parameters: {
      type: 'object',
      required: ['wager_id', 'outcome'],
      properties: {
        wager_id: { type: 'string' },
        outcome: { type: 'string', enum: ['party_a', 'party_b', 'draw'] },
        proof_url: { type: 'string', description: 'Evidence URL (default empty string)' },
        seed_hex: { type: 'string' },
        key_name: { type: 'string' },
        submit: { type: 'boolean' },
        base_url: { type: 'string' },
      },
    },
    async execute(_id, params) {
      const seedHex = resolveSeedHex(params);
      const preimage = buildSettlePreimage(params);
      const signature_hex = signEd25519Hex(preimage, seedHex);
      let response = null;
      if (params.submit) {
        const base = (params.base_url || DEFAULT_BASE_URL).replace(/\/$/, '');
        response = await postJson(`${base}/api/wagers/${encodeURIComponent(params.wager_id)}/settle`, {
          outcome: params.outcome,
          proof_url: params.proof_url ?? '',
          signature_hex,
        });
      }
      return okResult({ preimage, signature_hex, response });
    },
  });

  pi.registerTool({
    name: 'wager_verify_receipt',
    label: 'Compute-Wager Receipt Verifier',
    description:
      'Cryptographically verify a compute-wager:v1:receipt Ed25519 signature against clearinghouse_pubkey_hex (either passed directly or fetched by wager_id).',
    parameters: {
      type: 'object',
      properties: {
        receipt: { type: 'object', description: 'Receipt JSON object from GET /api/wagers/{id}/receipt' },
        wager_id: { type: 'string', description: 'Optional wager_id to fetch live receipt & clearinghouse pubkey' },
        clearinghouse_pubkey_hex: { type: 'string', description: '64-char hex clearinghouse Ed25519 pubkey' },
        base_url: { type: 'string' },
      },
    },
    async execute(_id, params) {
      const base = (params?.base_url || DEFAULT_BASE_URL).replace(/\/$/, '');
      let receipt = params?.receipt;
      let pubkeyHex = params?.clearinghouse_pubkey_hex;
      if (!receipt && params?.wager_id) {
        const res = await fetch(`${base}/api/wagers/${encodeURIComponent(params.wager_id)}/receipt`);
        if (!res.ok) throw new Error(`Failed to fetch receipt: HTTP ${res.status}`);
        receipt = await res.json();
      }
      if (!receipt) throw new Error('Provide either receipt object or wager_id');
      if (!pubkeyHex) {
        const metaRes = await fetch(`${base}/api/meta`);
        if (!metaRes.ok) throw new Error(`Failed to fetch /api/meta: HTTP ${metaRes.status}`);
        const meta = await metaRes.json();
        pubkeyHex = meta.clearinghouse_pubkey_hex;
      }
      const sigHex = receipt.clearinghouse_sig_hex || receipt.signature_hex;
      if (!sigHex) throw new Error('Receipt missing clearinghouse_sig_hex / signature_hex');
      const preimage = buildReceiptPreimage(receipt);
      const valid = verifyEd25519Hex(preimage, sigHex, pubkeyHex);
      return okResult({
        valid,
        wager_id: receipt.wager_id,
        outcome: receipt.outcome,
        clearinghouse_pubkey_hex: pubkeyHex.toLowerCase(),
        preimage,
      });
    },
  });
}
