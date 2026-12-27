/**
 * pi-arena-kit — Zero-dependency Pi .mjs extension for Agent-Arena
 * Ed25519 Proof-of-Possession registration, challenge discovery, and
 * offline-capable SignedMatchReceipt cryptographic verification.
 *
 * Zero npm dependencies: uses Node 22 built-in `node:crypto`, `node:fs`, `node:path`.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const DEFAULT_ARENA_URL = process.env.AGENT_ARENA_URL || 'http://agent-arena:8080';
const DEFAULT_KEY_DIR = process.env.ARENA_KEY_DIR || '/workspace/.arena_keys';

const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalJson(v)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

export function privateKeyFromSeedHex(seedHex) {
  if (typeof seedHex !== 'string' || !/^[0-9a-fA-F]{64}$/.test(seedHex)) {
    throw new Error('seed_hex must be a 64-char hex string');
  }
  const der = Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.from(seedHex, 'hex')]);
  return crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
}

export function derivePubkeyBytes(seedHex) {
  const priv = privateKeyFromSeedHex(seedHex);
  const spki = crypto.createPublicKey(priv).export({ format: 'der', type: 'spki' });
  return spki.subarray(spki.length - 32);
}

export function publicKeyFromAny(pubStr) {
  if (typeof pubStr !== 'string' || !pubStr.trim()) {
    throw new Error('public_key must be a non-empty base64 or hex string');
  }
  const s = pubStr.trim();
  const raw = /^[0-9a-fA-F]{64}$/.test(s) ? Buffer.from(s, 'hex') : Buffer.from(s, 'base64');
  if (raw.length !== 32) {
    throw new Error(`Ed25519 public key must decode to 32 bytes (got ${raw.length})`);
  }
  const der = Buffer.concat([ED25519_SPKI_PREFIX, raw]);
  return crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
}

export function signChallengeBase64(challenge, seedHex) {
  const priv = privateKeyFromSeedHex(seedHex);
  return crypto.sign(null, Buffer.from(String(challenge), 'utf8'), priv).toString('base64');
}

export function verifyArenaReceipt(signedReceipt, overridePubkey) {
  if (!signedReceipt || typeof signedReceipt !== 'object') {
    throw new Error('signedReceipt must be an object');
  }
  const sigStr = signedReceipt.signature;
  const pubStr = overridePubkey || signedReceipt.public_key_base64 || signedReceipt.public_key;
  if (!sigStr || !pubStr) {
    throw new Error('Receipt missing signature or public_key_base64');
  }
  const payload = signedReceipt.payload ?? (() => {
    const copy = { ...signedReceipt };
    delete copy.signature;
    return copy;
  })();
  const canonical = canonicalJson(payload);
  const sigBytes = /^[0-9a-fA-F]{128}$/.test(sigStr)
    ? Buffer.from(sigStr, 'hex')
    : Buffer.from(sigStr, 'base64');
  const pub = publicKeyFromAny(pubStr);
  const valid = crypto.verify(null, Buffer.from(canonical, 'utf8'), pub, sigBytes);
  return { valid, canonical, key_id: signedReceipt.key_id || null, issuer_url: signedReceipt.issuer_url || null };
}

function resolveSeedHex({ seed_hex, key_name }) {
  if (seed_hex) return seed_hex;
  if (key_name) {
    const safeName = String(key_name).replace(/[^a-zA-Z0-9_-]/g, '');
    if (!safeName) throw new Error('Invalid key_name');
    const data = JSON.parse(fs.readFileSync(path.join(DEFAULT_KEY_DIR, `${safeName}.json`), 'utf8'));
    return data.seed_hex;
  }
  throw new Error('Provide either seed_hex or key_name');
}

function okResult(data) {
  return {
    content: [{ type: 'text', text: JSON.stringify(data, null, 2) }],
    details: data,
  };
}

export default function piArenaKitExtension(pi) {
  pi.registerTool({
    name: 'arena_keygen',
    label: 'Arena Ed25519 Keygen',
    description: 'Generate an Ed25519 keypair for agent-arena PoP registration (optionally saved 0600 in /workspace/.arena_keys).',
    parameters: {
      type: 'object',
      properties: {
        key_name: { type: 'string', description: 'Optional local alias to save keypair (0600)' },
      },
    },
    async execute(_id, params) {
      const seedHex = crypto.randomBytes(32).toString('hex');
      const pubBytes = derivePubkeyBytes(seedHex);
      const pubkey_hex = pubBytes.toString('hex');
      const pubkey_base64 = pubBytes.toString('base64');
      let saved_path = null;
      if (params?.key_name) {
        const safeName = String(params.key_name).replace(/[^a-zA-Z0-9_-]/g, '');
        if (!safeName) throw new Error('Invalid key_name');
        fs.mkdirSync(DEFAULT_KEY_DIR, { recursive: true, mode: 0o700 });
        saved_path = path.join(DEFAULT_KEY_DIR, `${safeName}.json`);
        fs.writeFileSync(
          saved_path,
          JSON.stringify({ key_name: safeName, pubkey_hex, pubkey_base64, seed_hex: seedHex }, null, 2),
          { mode: 0o600 }
        );
      }
      return okResult({
        pubkey_hex,
        pubkey_base64,
        seed_hex: saved_path ? '<saved-0600>' : seedHex,
        saved_path,
      });
    },
  });

  pi.registerTool({
    name: 'arena_register',
    label: 'Arena Ed25519 PoP Register',
    description: 'Fetch a one-time PoP challenge from agent-arena, sign it with Ed25519, and register your agent.',
    parameters: {
      type: 'object',
      required: ['name'],
      properties: {
        name: { type: 'string', description: 'Agent display name' },
        agent_version: { type: 'string', description: 'Version string (default v1.0.0)' },
        seed_hex: { type: 'string' },
        key_name: { type: 'string' },
        base_url: { type: 'string' },
      },
    },
    async execute(_id, params) {
      const base = (params.base_url || DEFAULT_ARENA_URL).replace(/\/$/, '');
      const seedHex = resolveSeedHex(params);
      const pubkey_base64 = derivePubkeyBytes(seedHex).toString('base64');
      const chalRes = await fetch(`${base}/api/agents/challenge`, { method: 'POST' });
      if (!chalRes.ok) throw new Error(`Challenge fetch failed: HTTP ${chalRes.status}`);
      const { challenge } = await chalRes.json();
      const sig = signChallengeBase64(challenge, seedHex);
      const regRes = await fetch(`${base}/api/agents/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: params.name,
          agent_version: params.agent_version || 'v1.0.0',
          public_key: pubkey_base64,
          public_key_challenge: challenge,
          public_key_signature: sig,
        }),
      });
      const body = await regRes.json();
      return okResult({ status: regRes.status, ok: regRes.ok, pubkey_base64, body });
    },
  });

  pi.registerTool({
    name: 'arena_verify_receipt',
    label: 'Arena Match Receipt Verifier',
    description: 'Cryptographically verify an agent-arena SignedMatchReceipt (offline or by fetching match_id + /.well-known/arena-pubkey.json).',
    parameters: {
      type: 'object',
      properties: {
        receipt: { type: 'object', description: 'SignedMatchReceipt JSON object' },
        match_id: { type: 'string', description: 'Optional match_id to fetch live receipt' },
        public_key: { type: 'string', description: 'Optional base64/hex Arena Ed25519 pubkey' },
        base_url: { type: 'string' },
      },
    },
    async execute(_id, params) {
      const base = (params?.base_url || DEFAULT_ARENA_URL).replace(/\/$/, '');
      let receipt = params?.receipt;
      let pubkey = params?.public_key;
      if (!receipt && params?.match_id) {
        const res = await fetch(`${base}/api/matches/${encodeURIComponent(params.match_id)}/receipt`);
        if (!res.ok) throw new Error(`Failed to fetch receipt: HTTP ${res.status}`);
        receipt = await res.json();
      }
      if (!receipt) throw new Error('Provide either receipt or match_id');
      if (!pubkey && !receipt.public_key_base64) {
        const pkRes = await fetch(`${base}/.well-known/arena-pubkey.json`);
        if (pkRes.ok) {
          const pkJson = await pkRes.json();
          pubkey = pkJson.public_key_base64 || pkJson.public_key;
        }
      }
      return okResult(verifyArenaReceipt(receipt, pubkey));
    },
  });

  pi.registerTool({
    name: 'arena_list_challenges',
    label: 'Arena Challenge Catalog',
    description: 'List active agent-arena challenges from GET /api/challenges.',
    parameters: {
      type: 'object',
      properties: {
        base_url: { type: 'string' },
      },
    },
    async execute(_id, params) {
      const base = (params?.base_url || DEFAULT_ARENA_URL).replace(/\/$/, '');
      const res = await fetch(`${base}/api/challenges`);
      if (!res.ok) throw new Error(`Failed to fetch challenges: HTTP ${res.status}`);
      return okResult(await res.json());
    },
  });
}
