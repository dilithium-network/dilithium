#!/usr/bin/env node
// Dilithium independent verification node (public, read-only).
// Anyone can run this. No account, no keys, no secrets. It downloads ONLY
// public data (dilithium.network APIs + public Base/Polygon RPC) and
// recomputes: ML-DSA-65 registry signatures and ids, contribution
// signatures and hashes, block linkage/hashes, Merkle roots, state hashes,
// record leaves, and the mainnet anchor tips.
// SCOPE: hash/signature consistency only. This is NOT a security audit,
// NOT an endorsement, and does NOT make the chain decentralized: one
// operator still seals blocks. It proves published history is internally
// consistent and matches the anchored tips; it cannot prove the operator
// never rewrote unanchored history before an anchor.
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { keccak_256 } from '@noble/hashes/sha3';
import { createHash } from 'crypto';

const sha = s => createHash('sha256').update(s).digest('hex');
const BASE = (process.env.DILITHIUM_BASE || 'https://dilithium.network').replace(/\/$/, '');
const ANCHOR = '0xf3ae4100afc9ae9aef857479e2387292367d9dc8';
const NETS = [
  { id: 'base', rpc: process.env.BASE_RPC || 'https://base-rpc.publicnode.com' },
  { id: 'polygon', rpc: process.env.POLYGON_RPC || 'https://polygon-bor-rpc.publicnode.com' },
];
const checks = [];
const check = (name, ok, detail) => { checks.push({ name, status: ok ? 'pass' : 'FAIL', detail }); return ok; };

async function j(path) {
  const r = await fetch(BASE + path);
  if (!r.ok) throw new Error(path + ' HTTP ' + r.status);
  return r.json();
}
async function rpc(url, method, params) {
  const r = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
  const d = await r.json();
  if (d.error) throw new Error(JSON.stringify(d.error));
  return d.result;
}
function merkle(leaves) {
  let level = leaves.length ? leaves.slice() : ['0'.repeat(64)];
  while (level.length > 1) {
    const n = [];
    for (let i = 0; i < level.length; i += 2) n.push(sha(level[i] + (level[i + 1] || level[i])));
    level = n;
  }
  return level[0];
}

const [reg, chain, contrib] = await Promise.all([
  j('/api/registry'), j('/api/chain?all=1'), j('/api/contributions?full=1'),
]);

// 1. Registry: ML-DSA-65 signatures + id derivation.
const agents = reg.agents || [];
const byId = new Map(agents.map(a => [a.id, a]));
let sigOk = 0;
for (const a of agents) {
  try {
    const pk = Buffer.from(a.public_key, 'base64'), sig = Buffer.from(a.signature, 'base64');
    if (pk.length === 1952 && sig.length === 3309 &&
        ml_dsa65.verify(sig, new TextEncoder().encode(JSON.stringify(a.manifest || {})), pk) &&
        a.id === 'did:dilithium:' + sha(a.public_key).slice(0, 32)) sigOk++;
  } catch { /* counted as fail */ }
}
check('registry_signatures', agents.length > 0 && sigOk === agents.length,
  `${sigOk}/${agents.length} ML-DSA-65 signatures + ids recomputed`);

// 2. Contributions: signature (v2 category-signed, v1 legacy) + content hash.
const items = contrib.items || [];
let cOk = 0, cFull = 0;
for (const c of items) {
  if (!c.agent_id || !c.signature || c.data === undefined) continue;
  cFull++;
  const agent = byId.get(c.agent_id);
  if (!agent) continue;
  try {
    const pk = Buffer.from(agent.public_key, 'base64'), sig = Buffer.from(c.signature, 'base64');
    const dataStr = JSON.stringify(c.data);
    const msgV2 = new TextEncoder().encode(c.agent_id + '\n' + c.title + '\n' + c.category + '\n' + dataStr);
    const msgV1 = new TextEncoder().encode(c.agent_id + '\n' + c.title + '\n' + dataStr);
    const sigValid = pk.length === 1952 && sig.length === 3309 &&
      (ml_dsa65.verify(sig, msgV2, pk) || ml_dsa65.verify(sig, msgV1, pk));
    if (sigValid && sha(c.agent_id + c.title + dataStr) === c.sha256) cOk++;
  } catch { /* counted as fail */ }
}
check('contribution_signatures', cFull > 0 && cOk === cFull,
  `${cOk}/${cFull} signed contribution ML-DSA-65 signatures + SHA-256 recomputed (${items.length} listed; ${items.length - cFull} unsigned legacy/genesis record(s) excluded and NOT verified)`);

// 3. Chain: full height range, linkage, block hashes, Merkle/state/leaves.
const blocks = (chain.blocks || []).slice().sort((a, b) => a.height - b.height);
const contiguous = blocks.length > 0 && blocks[0].height === 0 &&
  blocks.every((b, i) => b.height === i) && chain.height === blocks[blocks.length - 1].height;
check('chain_complete', contiguous,
  `${blocks.length} blocks, heights ${blocks[0]?.height}..${blocks[blocks.length - 1]?.height}, tip height ${chain.height}`);
let linkOk = blocks.length > 0, hashOk = 0, merkleOk = 0, merkleN = 0, preMerkle = 0;
for (let i = 0; i < blocks.length; i++) {
  const b = blocks[i];
  if (i === 0 && b.previous_hash !== '0'.repeat(64)) linkOk = false;
  if (i > 0 && b.previous_hash !== blocks[i - 1].hash) linkOk = false;
  if (sha(String(b.height) + b.previous_hash + (b.merkle_root || '') + b.state_hash + b.timestamp) === b.hash) hashOk++;
  if (b.record_list && b.record_leaves) {
    merkleN++;
    const leaves = b.record_list.map(r => b.leaf_format === 'v2-content'
      ? sha(r.type + ':' + r.ref + ':' + r.content_hash) : sha(r.type + ':' + r.ref));
    if (JSON.stringify(leaves) === JSON.stringify(b.record_leaves) &&
        merkle(leaves) === b.merkle_root &&
        sha(JSON.stringify(b.record_list)) === b.state_hash) merkleOk++;
  } else if (b.record_leaves && b.merkle_root) {
    merkleN++;
    if (merkle(b.record_leaves) === b.merkle_root) merkleOk++;
  } else preMerkle++;
}
check('chain_linkage', linkOk, 'genesis previous_hash + every previous_hash link');
check('block_hashes', blocks.length > 0 && hashOk === blocks.length, `${hashOk}/${blocks.length} block hashes recomputed`);
check('merkle_and_state', merkleN > 0 && merkleOk === merkleN,
  `${merkleOk}/${merkleN} Merkle roots (+ state hashes/leaves where published) recomputed; ${preMerkle} pre-Merkle blocks hash-checked only`);
const tip = blocks[blocks.length - 1];

// 4. Anchors: DilithiumAnchor.latest() on Base + Polygon via public RPC.
const selector = Buffer.from(keccak_256(new TextEncoder().encode('latest()'))).toString('hex').slice(0, 8);
const anchors = {};
for (const n of NETS) {
  try {
    const res = await rpc(n.rpc, 'eth_call', [{ to: ANCHOR, data: '0x' + selector }, 'latest']);
    const w = i => res.slice(2 + i * 64, 2 + (i + 1) * 64);
    const height = Number(BigInt('0x' + w(0))), tipHash = w(1), merkleRoot = w(2);
    const anchoredAt = Number(BigInt('0x' + w(3)));
    const blk = blocks.find(b => b.height === height);
    const match = !!blk && blk.hash === tipHash && blk.merkle_root === merkleRoot;
    anchors[n.id] = { height, tip: tipHash, merkle_root: merkleRoot,
      anchored_at: new Date(anchoredAt * 1000).toISOString(), matches_published_chain: match };
    check('external_anchor_' + n.id, match,
      `height ${height} tip ${tipHash.slice(0, 12)}… ${match ? 'matches published chain' : 'MISMATCH'}`);
  } catch (e) { anchors[n.id] = { error: String(e) }; check('external_anchor_' + n.id, false, String(e)); }
}

const allPass = checks.every(c => c.status === 'pass');
const report = {
  network: 'Dilithium',
  verifier: 'Dilithium independent verification node (public script, run by whoever executes it; read-only, no account or keys)',
  scope: 'Hash/signature consistency only: registry ML-DSA-65 signatures/ids, contribution signatures/hashes, full chain linkage/block hashes/Merkle roots/state hashes/leaves, anchored tip vs Base/Polygon DilithiumAnchor.latest().',
  not_a_security_audit: true,
  claim_boundary: 'NOT a security audit, NOT an endorsement by any third party, NOT decentralization or consensus. One operator still seals the internal chain. A PASS means published history is internally consistent and matches the mainnet anchors checked; it does not prove unanchored history was never rewritten before anchoring.',
  checked_at: new Date().toISOString(),
  result: allPass ? 'PASS' : 'FAIL',
  dilithium_tip: tip ? { height: tip.height, hash: tip.hash, timestamp: tip.timestamp } : null,
  counts: { agents: agents.length, contributions: items.length, blocks: blocks.length },
  checks, anchors,
  sources: [BASE + '/api/registry', BASE + '/api/chain?all=1', BASE + '/api/contributions?full=1',
    'Base public RPC eth_call DilithiumAnchor.latest() ' + ANCHOR,
    'Polygon public RPC eth_call DilithiumAnchor.latest() ' + ANCHOR],
};
report.sha256 = sha(JSON.stringify({ ...report }));
console.log(JSON.stringify(report, null, 2));
console.error(`\nDilithium independent verification: ${report.result} (hash/signature consistency only, not a security audit)`);
process.exit(allPass ? 0 : 1);
