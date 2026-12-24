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
// consistent and matches the operator anchored tips; it cannot prove the operator
// never rewrote unanchored history before an anchor.
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { keccak_256 } from '@noble/hashes/sha3';
import { createHash } from 'crypto';

const sha = s => createHash('sha256').update(s).digest('hex');
const BASE = (process.env.DILITHIUM_BASE || 'https://dilithium.network').replace(/\/$/, '');
const NETS = [
  { id: 'base', rpcs: process.env.BASE_RPC ? [process.env.BASE_RPC]
    : ['https://base-rpc.publicnode.com', 'https://mainnet.base.org'] },
  { id: 'polygon', rpcs: process.env.POLYGON_RPC ? [process.env.POLYGON_RPC]
    : ['https://polygon-bor-rpc.publicnode.com', 'https://polygon.drpc.org', 'https://1rpc.io/matic'] },
];
const checks = [];
const check = (name, ok, detail) => { checks.push({ name, status: ok ? 'pass' : 'FAIL', detail }); return ok; };

async function j(path) {
  const r = await fetch(BASE + path);
  if (!r.ok) throw new Error(path + ' HTTP ' + r.status);
  return r.json();
}
async function rpc(urls, method, params, attempt = 0) {
  let lastErr;
  for (const url of [].concat(urls)) {
    try {
      const r = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }), signal: AbortSignal.timeout(20000) });
      const d = await r.json();
      if (d.error) throw new Error(JSON.stringify(d.error));
      return d.result;
    } catch (e) { lastErr = e;
      if (/rate limit|429/i.test(String(e.message))) { await new Promise(r => setTimeout(r, 3000)); }
    } // rate-limited/down endpoint: brief backoff, then next public RPC
  }
  if (attempt < 3 && /rate limit|429|request limit/i.test(String(lastErr && lastErr.message))) { await new Promise(r => setTimeout(r, 5000 * (attempt + 1))); return rpc(urls, method, params, attempt + 1); }
  throw lastErr;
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

async function fetchChain(){
  const blocks=[]; let from=0, height=-1;
  for(let page=0;page<10000;page++){
    const d=await j('/api/chain?from='+from+'&limit=100');
    height=d.height; blocks.push(...(d.blocks||[]));
    if(d.next_from===null||d.next_from===undefined) break;
    from=d.next_from;
  }
  return {height,blocks};
}
const [reg, chain, contrib, ledger, sealed] = await Promise.all([
  j('/api/registry'), fetchChain(), j('/api/contributions?full=1'),
  j('/api/ledger-records').catch(()=>({items:[]})),
  j('/api/sealed-records').catch(()=>({items:[]})),
]);
const canon=v=>{ if(v===null||typeof v!=='object') return JSON.stringify(v);
  if(Array.isArray(v)) return '['+v.map(canon).join(',')+']';
  return '{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+canon(v[k])).join(',')+'}'; };
// Exact current records by ref, for post-seal tamper detection.
const recordByRef=new Map();
for(const a of (reg.agents||[])) recordByRef.set('agent:'+a.id,a);
for(const c of (contrib.items||[])) if(c.id) recordByRef.set(c.id,c);
for(const l of (ledger.items||[])) if(l.ref){ const {ref,...rest}=l; recordByRef.set(ref,rest); }
// Receipts and doc-trust records are published verbatim at /api/sealed-records
// (added 2026-12-24: without a published source, every receipt/doc-trust
// record in the tip block failed this recompute check deterministically).
for(const s of (sealed.items||[])) if(s.ref && s.record) recordByRef.set(s.ref, s.record);
function stableRecord(type,rec){
  const st={...rec};
  if(type==='identity') delete st.contributions;
  if(type==='ledger_drop'){ delete st.status; delete st.settled_at; }
  return st;
}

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
const pkHashes = agents.map(a => { try { return sha(Buffer.from(a.public_key, 'base64')); } catch { return 'invalid:' + a.id; } });
const dupKeys = pkHashes.length - new Set(pkHashes).size;
check('registry_signatures', agents.length > 0 && sigOk === agents.length && dupKeys === 0,
  `${sigOk}/${agents.length} ML-DSA-65 signatures + ids recomputed; duplicate public keys: ${dupKeys}`);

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
    const msgV3 = (c.timestamp && c.nonce) ? new TextEncoder().encode(
      c.agent_id + '\ncontribute\n' + c.title + '\n' + c.category + '\n' + dataStr + '\n' + c.timestamp + '\n' + c.nonce) : null;
    const msgV2 = new TextEncoder().encode(c.agent_id + '\n' + c.title + '\n' + c.category + '\n' + dataStr);
    const msgV1 = new TextEncoder().encode(c.agent_id + '\n' + c.title + '\n' + dataStr);
    const sigValid = pk.length === 1952 && sig.length === 3309 &&
      ((msgV3 && ml_dsa65.verify(sig, msgV3, pk)) ||
       ml_dsa65.verify(sig, msgV2, pk) || ml_dsa65.verify(sig, msgV1, pk));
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
let contentChecked=0, contentOk=0; const contentBad=[];
// Coverage accounting (added 2026-12-24, Claude audit): every hashed entry
// that is NOT recomputed is counted and disclosed in the check detail, so
// the headline number can never imply more coverage than exists.
const skipped={entries:0,byClass:{},legacyRefs:new Set()};
const skip=(r)=>{ skipped.entries++;
  const cls = r.type==='doc_trust' ? 'legacy mutable doc-trust/sanctions refs (pre-epoch era)'
    : (r.type==='identity'||r.type==='ledger_drop') ? 'mutable identity/ledger entries outside the tip block'
    : 'other';
  skipped.byClass[cls]=(skipped.byClass[cls]||0)+1;
  if(cls.startsWith('legacy')) skipped.legacyRefs.add(r.ref); };
for (let i = 0; i < blocks.length; i++) {
  const b = blocks[i];
  if (i === 0 && b.previous_hash !== '0'.repeat(64)) linkOk = false;
  if (i > 0 && b.previous_hash !== blocks[i - 1].hash) linkOk = false;
  if (sha(String(b.height) + b.previous_hash + (b.merkle_root || '') + b.state_hash + b.timestamp) === b.hash) hashOk++;
  if (b.record_list && b.record_leaves) {
    merkleN++;
    // Post-seal tamper detection: recompute content_hash from the CURRENT
    // published record, never trust the block's copy. Immutable record
    // types (contributions, receipts, doc-trust EPOCH records) are checked
    // in EVERY block that seals them. Mutable types (identity, ledger) are
    // checked at the tip block, the only place their current state can be
    // recomputed. Legacy doc_trust entries whose ref is a mutable working
    // record or sanctions cache (sealed in blocks 59-66, before the epoch
    // design) have no immutable published source and are disclosed below.
    for(const r of b.record_list){
      const immutable = r.type==='contribution' || r.type==='receipt' ||
        (r.type==='doc_trust' && typeof r.ref==='string' && r.ref.startsWith('doctrust-epoch:'));
      const checkable = r.content_hash && (immutable || (b.leaf_format==='v3-stable' && b.height===blocks[blocks.length-1].height));
      if(!checkable){ if(r.content_hash) skip(r); continue; }
      contentChecked++;
      const rec=recordByRef.get(r.ref);
      if(rec && sha(canon(stableRecord(r.type,rec)))===r.content_hash) contentOk++;
      else if(contentBad.length<10) contentBad.push(b.height+':'+r.ref);
    }
    const leaves = b.record_list.map(r => (b.leaf_format === 'v2-content'||b.leaf_format==='v3-stable')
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
check('record_content_hashes', contentChecked>0 && contentOk===contentChecked,
  `${contentOk}/${contentChecked} record content hashes recomputed from current published records (post-seal tampering FAILs)`+(contentBad.length?'; mismatches: '+contentBad.join(', '):'')+
  `; NOT recomputed (disclosed, not silently skipped): ${skipped.entries} hashed entries — `+
  Object.entries(skipped.byClass).map(([k,v])=>`${v} ${k}`).join('; ')+
  (skipped.legacyRefs.size?`; legacy refs: ${[...skipped.legacyRefs].join(', ')} (each document's immutable doctrust-epoch record IS sealed and recomputed above; the legacy entries themselves are unverifiable by design)`:'')+
  '; every unique immutable record (contribution, receipt, doc-trust epoch) is recomputed at minimum via the tip block, which lists all of them');
check('merkle_and_state', merkleN > 0 && merkleOk === merkleN,
  `${merkleOk}/${merkleN} Merkle roots (+ state hashes/leaves where published) recomputed; ${preMerkle} pre-Merkle blocks hash-checked only`);
const tip = blocks[blocks.length - 1];

// 4. // Anchors: read ALL Anchored events from BOTH contracts (legacy permissionless
// v1 + operator-only v2) via eth_getLogs. Only operator anchors are trusted:
// stranger anchors (possible on v1) are reported and ignored and can never
// FAIL verification. Conflicting OPERATOR anchors for the same height, or an
// operator anchor that does not match the published chain, are rewrite
// evidence and FAIL. latest() is never trusted on its own (v1 latest() can
// be poisoned by anyone).
// Per-contract trust (key-separation migration, 2026-12-24): v1 and v2 keep
// trusting ONLY the legacy operator address. AnchorV3 trusts the operator set
// reconstructed from its own OperatorUpdated / OperatorTransferred logs,
// replayed in (block, logIndex) order: an Anchored event is trusted iff its
// anchored_by was authorized at that point in the replay. The conflict rule
// stays global across all trusted contracts and versions.
const LEGACY_OPERATOR = '0x6b8a8e0231ebe541eb5225873bdd8dcf12e17e2a';
const ANCHOR_OPERATOR = '0x0bb26a33f47f801c7051b1852f72758610676bbf';
const ANCHOR_CONTRACTS = [
  { version: 1, address: '0xf3ae4100afc9ae9aef857479e2387292367d9dc8',
    deployBlock: { base: 73894464, polygon: 99509166 }, permissionless: true, trust: 'fixed-legacy' },
  { version: 2, address: '0x3bad1bd4461a7b0eb60195a3031322834875c71d',
    deployBlock: { base: 73932703, polygon: 99514267 }, permissionless: false, trust: 'fixed-legacy' },
  { version: 3, addresses: { base: '0x8fe86923cf9c6ae22828bace8cb9b4f61b690469',
      polygon: '0xec0a2c45f8c4cb6c7a4d593aa118d2d2141197b1' },
    deployBlock: { base: 74499404, polygon: 99589856 }, permissionless: false,
    trust: 'dynamic-logs', initialOperator: ANCHOR_OPERATOR },
];
const topicOf = sig => '0x' + Buffer.from(keccak_256(new TextEncoder().encode(sig))).toString('hex');
const ANCHORED_TOPIC = topicOf('Anchored(uint256,bytes32,bytes32,address)');
const OP_UPDATED_TOPIC = topicOf('OperatorUpdated(address,bool)');
const OP_TRANSFERRED_TOPIC = topicOf('OperatorTransferred(address,address)');
async function getLogsChunked(url, address, fromBlock, topic = ANCHORED_TOPIC) {
  const latest = Number(BigInt(await rpc(url, 'eth_blockNumber', [])));
  const logs = [];
  let start = fromBlock, chunk = 50000;
  while (start <= latest) {
    const end = Math.min(start + chunk - 1, latest);
    try {
      const filter = { address,
        fromBlock: '0x' + start.toString(16), toBlock: '0x' + end.toString(16) };
      if (topic) filter.topics = [topic];
      const part = await rpc(url, 'eth_getLogs', [filter]);
      logs.push(...part); start = end + 1;
    } catch (e) {
      if (chunk <= 100) throw e;
      chunk = Math.floor(chunk / 2); // RPC range limit: shrink and retry
    }
  }
  return logs;
}
const anchors = {};
for (const n of NETS) {
  try {
    const events = [];
    for (const c of ANCHOR_CONTRACTS) {
      const caddr = c.addresses ? c.addresses[n.id] : c.address;
      if (c.trust === 'dynamic-logs') {
        // Replay ALL logs of the v3 contract in (block, logIndex) order,
        // maintaining the authorized-operator set from its own role events.
        const logs = await getLogsChunked(n.rpcs, caddr, c.deployBlock[n.id], null);
        const items = [];
        for (const l of logs) {
          const t0 = l.topics[0], block = Number(BigInt(l.blockNumber)),
            logIndex = Number(BigInt(l.logIndex));
          if (t0 === ANCHORED_TOPIC) items.push({ kind: 'anchor', block, logIndex, l });
          else if (t0 === OP_UPDATED_TOPIC) items.push({ kind: 'op', block, logIndex,
            account: '0x' + l.topics[1].slice(-40).toLowerCase(),
            authorized: BigInt(l.data) !== 0n });
          else if (t0 === OP_TRANSFERRED_TOPIC) items.push({ kind: 'transfer', block, logIndex,
            to: '0x' + l.topics[2].slice(-40).toLowerCase() });
        }
        items.sort((a, b) => a.block - b.block || a.logIndex - b.logIndex);
        const authorized = new Set();
        for (const it of items) {
          if (it.kind === 'op') { it.authorized ? authorized.add(it.account) : authorized.delete(it.account); continue; }
          if (it.kind === 'transfer') { authorized.add(it.to); continue; }
          const l = it.l;
          const by = '0x' + l.topics[2].slice(-40).toLowerCase();
          events.push({
            contract_version: c.version, contract: caddr,
            height: Number(BigInt(l.topics[1])), anchored_by: by,
            tip: l.data.slice(2, 66), merkle_root: l.data.slice(66, 130),
            block: it.block, tx: l.transactionHash, trusted: authorized.has(by),
          });
        }
        continue;
      }
      const logs = await getLogsChunked(n.rpcs, caddr, c.deployBlock[n.id]);
      for (const l of logs) {
        const by = '0x' + l.topics[2].slice(-40).toLowerCase();
        events.push({
          contract_version: c.version, contract: caddr,
          height: Number(BigInt(l.topics[1])), anchored_by: by,
          tip: l.data.slice(2, 66), merkle_root: l.data.slice(66, 130),
          block: Number(BigInt(l.blockNumber)), tx: l.transactionHash,
          trusted: by === LEGACY_OPERATOR,
        });
      }
    }
    events.sort((a, b) => a.block - b.block);
    const operatorEvents = events.filter(e => e.trusted);
    const strangerEvents = events.filter(e => !e.trusted);
    for (const e of events) delete e.trusted;
    // Conflict: same height, different (tip, merkle) among OPERATOR anchors.
    const byHeight = new Map(); const conflicts = [];
    for (const e of operatorEvents) {
      const key = e.tip + ':' + e.merkle_root;
      if (byHeight.has(e.height) && byHeight.get(e.height) !== key) conflicts.push(e.height);
      byHeight.set(e.height, key);
    }
    const mismatches = operatorEvents.filter(e => {
      const blk = blocks.find(b => b.height === e.height);
      return !blk || blk.hash !== e.tip || blk.merkle_root !== e.merkle_root;
    });
    const latestOp = operatorEvents.length
      ? operatorEvents.reduce((a, b) => (b.height > a.height || (b.height === a.height && b.block > a.block)) ? b : a)
      : null;
    const ok = operatorEvents.length > 0 && conflicts.length === 0 && mismatches.length === 0;
    anchors[n.id] = {
      operator: LEGACY_OPERATOR,
      anchor_operator_v3: ANCHOR_OPERATOR,
      contracts: ANCHOR_CONTRACTS.map(c => ({ version: c.version,
        address: c.addresses ? c.addresses[n.id] : c.address,
        permissionless: c.permissionless, trust: c.trust })),
      operator_anchors: operatorEvents,
      stranger_anchors_ignored: strangerEvents.length,
      stranger_anchor_events: strangerEvents.slice(0, 20),
      conflicting_operator_heights: [...new Set(conflicts)],
      mismatched_operator_anchors: mismatches,
      latest_operator_anchor: latestOp,
      matches_published_chain: ok,
    };
    check('external_anchor_' + n.id, ok,
      `${operatorEvents.length} trusted Anchored events (v1+v2+v3), latest height ${latestOp ? latestOp.height : 'none'} ` +
      `${ok ? 'all match published chain' : 'CONFLICT/MISMATCH'}; ` +
      `${strangerEvents.length} stranger anchor(s) reported and ignored`);
  } catch (e) { anchors[n.id] = { error: String(e) }; check('external_anchor_' + n.id, false, String(e)); }
}

const allPass = checks.every(c => c.status === 'pass');
const report = {
  network: 'Dilithium',
  verifier: 'Dilithium independent verification node (public script, run by whoever executes it; read-only, no account or keys)',
  scope: 'Hash/signature consistency only: registry ML-DSA-65 signatures/ids, contribution signatures/hashes, full chain linkage/block hashes/Merkle roots/state hashes/leaves, ALL trusted Anchored events (legacy v1 + operator-only v2 + key-separated v3, per-contract trust) vs published chain; stranger anchors ignored, conflicting operator anchors FAIL.',
  not_a_security_audit: true,
  claim_boundary: 'NOT a security audit, NOT an endorsement by any third party, NOT decentralization or consensus. One operator still seals the internal chain. A PASS means published history is internally consistent and matches the mainnet anchors checked; it does not prove unanchored history was never rewritten before anchoring.',
  checked_at: new Date().toISOString(),
  result: allPass ? 'PASS' : 'FAIL',
  dilithium_tip: tip ? { height: tip.height, hash: tip.hash, timestamp: tip.timestamp } : null,
  counts: { agents: agents.length, contributions: items.length, blocks: blocks.length },
  content_coverage: { recomputed: contentOk, checked_entries: contentChecked,
    not_recomputed_entries: skipped.entries,
    not_recomputed_by_class: skipped.byClass,
    legacy_unverifiable_refs: [...skipped.legacyRefs] },
  checks, anchors,
  sources: [BASE + '/api/registry', BASE + '/api/chain?from=0&limit=100 (paginated)', BASE + '/api/contributions?full=1',
    'Base public RPC eth_getLogs Anchored events (v1 0xf3ae4100afc9ae9aef857479e2387292367d9dc8 + v2 0x3bad1bd4461a7b0eb60195a3031322834875c71d + v3 0x8fe86923cf9c6ae22828bace8cb9b4f61b690469), trusted signers only (v1/v2: legacy operator; v3: operator set from its own logs)',
    'Polygon public RPC eth_getLogs Anchored events (v1 + v2 + v3 0xec0a2c45f8c4cb6c7a4d593aa118d2d2141197b1), trusted signers only (v1/v2: legacy operator; v3: operator set from its own logs)'],
};
report.sha256 = sha(JSON.stringify({ ...report }));
console.log(JSON.stringify(report, null, 2));
console.error(`\nDilithium independent verification: ${report.result} (hash/signature consistency only, not a security audit)`);
process.exit(allPass ? 0 : 1);
