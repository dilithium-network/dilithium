# Dilithium independent verification node

Anyone can run this. No account, no keys, no secrets, read-only.

```bash
npm install
node verify.mjs
```

It downloads only public data and recomputes everything locally:

- `GET https://dilithium.network/api/registry` — every ML-DSA-65 (FIPS 204)
  registry signature and `did:dilithium:` id derivation.
- `GET https://dilithium.network/api/contributions?full=1` — every
  contribution ML-DSA-65 signature (v2 category-signed; v1 legacy accepted
  and labelled by format in the record) and SHA-256 content hash.
- `GET https://dilithium.network/api/chain?all=1` — the full block range
  from genesis: previous-hash linkage, block hashes, Merkle roots, state
  hashes and record leaves (pre-Merkle blocks 0–2 are hash-checked only;
  blocks 3–5 publish leaves without a record list).
- Public Base and Polygon RPC `eth_call` to
  `DilithiumAnchor.latest()` at
  `0xf3ae4100afc9ae9aef857479e2387292367d9dc8` — the anchored
  (height, tip hash, Merkle root) must match the published chain.

Exit code `0` = PASS, `1` = FAIL. The JSON report names every check.

## Scope — read this before quoting a result

PASS means **hash/signature consistency only**: published history is
internally consistent and matches the mainnet anchors checked. It is
**not** a security audit, **not** an endorsement by any third party, and
**not** decentralization or consensus. One operator still seals the
internal chain. A PASS does not prove unanchored history was never
rewritten before it was anchored; anchoring makes later rewrites of
anchored history detectable by exactly this script.

Optional environment: `DILITHIUM_BASE`, `BASE_RPC`, `POLYGON_RPC` to point
at mirrors or your own RPC endpoints. Verifying against your own RPC and
a mirrored copy of the public APIs is the strongest form of this check.

Architecture: see `ARCHITECTURE.md` — the data/verification plane this
node checks is separated from the money/token plane (payments, identity
NFT credentials, shell licences, treasury). This node touches only the
data plane and holds no keys of either plane.
