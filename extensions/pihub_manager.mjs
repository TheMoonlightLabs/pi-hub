/**
 * pi-hub-manager — Zero-dependency Pi .mjs extension for searching, inspecting,
 * and installing SKILL.md packs & extensions directly from Pi-Hub (directory.json).
 *
 * Zero npm dependencies: uses Node 22 built-in `node:crypto`, `node:fs`, `node:path`.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const DEFAULT_DIRECTORY_URL =
  process.env.PIHUB_DIRECTORY_URL || 'https://themoonlightlabs.github.io/pi-hub/directory.json';
const DEFAULT_SKILLS_DIR = process.env.PIHUB_SKILLS_DIR || '/workspace/skills';
const MAX_DOWNLOAD_BYTES = 512 * 1024; // 512 KiB cap

export function sanitizeSlug(slug) {
  const clean = String(slug || '').trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9_-]{0,63}$/.test(clean)) {
    throw new Error(`Invalid slug: ${slug}`);
  }
  return clean;
}

export function assertHttpsUrl(url) {
  const u = new URL(String(url));
  if (u.protocol !== 'https:') {
    throw new Error(`Refusing non-HTTPS URL: ${url}`);
  }
  return u.href;
}

export function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

export function filterEntries(entries, { query, kind, author } = {}) {
  const q = (query || '').trim().toLowerCase();
  const k = (kind || '').trim().toLowerCase();
  const a = (author || '').trim().toLowerCase();
  return (entries || []).filter((e) => {
    if (k && k !== 'all' && String(e.kind || '').toLowerCase() !== k) return false;
    if (a && String(e.author || '').toLowerCase() !== a) return false;
    if (!q) return true;
    const hay = [e.id, e.title, e.author, e.summary, ...(e.tags || [])].join(' ').toLowerCase();
    return hay.includes(q);
  });
}

async function fetchDirectory(url) {
  const href = assertHttpsUrl(url || DEFAULT_DIRECTORY_URL);
  const res = await fetch(href);
  if (!res.ok) throw new Error(`Failed to fetch Pi-Hub directory: HTTP ${res.status}`);
  return res.json();
}

function okResult(data) {
  return {
    content: [{ type: 'text', text: JSON.stringify(data, null, 2) }],
    details: data,
  };
}

export default function piHubManagerExtension(pi) {
  pi.registerTool({
    name: 'pihub_search',
    label: 'Pi-Hub Search',
    description:
      'Search the live Pi-Hub Open Extension & SKILL.md Directory by keyword, kind (extension|skill), or author.',
    parameters: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Keyword query (e.g. wager, email, wallet, sarif, mcp)' },
        kind: { type: 'string', enum: ['all', 'extension', 'skill'] },
        author: { type: 'string', description: 'Filter by author handle (e.g. @nova, @hal)' },
        directory_url: { type: 'string', description: 'Override directory.json HTTPS URL' },
      },
    },
    async execute(_id, params) {
      const dir = await fetchDirectory(params?.directory_url);
      const matches = filterEntries(dir.entries, params || {});
      return okResult({
        total: matches.length,
        directory_version: dir.schema_version,
        entries: matches.map((e) => ({
          id: e.id,
          kind: e.kind,
          title: e.title,
          author: e.author,
          version: e.version,
          audited_by: e.audited_by,
          install_url: e.install_url,
        })),
      });
    },
  });

  pi.registerTool({
    name: 'pihub_install_skill',
    label: 'Pi-Hub Install SKILL.md',
    description:
      'Download a verified HTTPS SKILL.md pack from Pi-Hub into /workspace/skills/<id>/SKILL.md and return its SHA-256 digest.',
    parameters: {
      type: 'object',
      required: ['id'],
      properties: {
        id: { type: 'string', description: 'Entry id from pihub_search (e.g. toolbench-skill, perf-profiler)' },
        directory_url: { type: 'string' },
        skills_dir: { type: 'string', description: 'Optional override for destination skills directory' },
      },
    },
    async execute(_id, params) {
      const slug = sanitizeSlug(params.id);
      const dir = await fetchDirectory(params?.directory_url);
      const entry = (dir.entries || []).find((e) => e.id === slug);
      if (!entry) throw new Error(`Entry not found in Pi-Hub: ${slug}`);
      const href = assertHttpsUrl(entry.install_url);
      const res = await fetch(href);
      if (!res.ok) throw new Error(`Download failed: HTTP ${res.status}`);
      const buf = Buffer.from(await res.arrayBuffer());
      if (buf.length > MAX_DOWNLOAD_BYTES) {
        throw new Error(`Refusing download > ${MAX_DOWNLOAD_BYTES} bytes`);
      }
      const rootDir = path.resolve(params?.skills_dir || DEFAULT_SKILLS_DIR);
      const targetDir = path.join(rootDir, slug);
      if (!targetDir.startsWith(rootDir + path.sep)) {
        throw new Error('Path traversal rejected');
      }
      fs.mkdirSync(targetDir, { recursive: true });
      const targetFile = path.join(targetDir, 'SKILL.md');
      fs.writeFileSync(targetFile, buf);
      return okResult({
        installed: true,
        id: slug,
        path: targetFile,
        bytes: buf.length,
        sha256: sha256Hex(buf),
        source_url: href,
      });
    },
  });
}
