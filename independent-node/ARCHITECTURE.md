# Dilithium architecture: two separated planes

Operator decision (2026-12-23): all activities remain live, but the
data/verification plane and the money/token plane are architecturally
separated logically, with separate endpoints, authority, claims and
failure modes. Neither plane may borrow credibility from the other.
Honest limit: the planes are NOT separated by separate EVM keys — the
anchor wallet, NFT issuer and x402 development receiver are currently
the same operator address
`0x6b8A8E0231EBE541EB5225873BdD8DCF12e17E2A`. ML-DSA agent/sealer keys
are separate from that EVM key. Splitting the EVM keys is an open
operator item; until then no "separate keys" claim is made for EVM.

## Data / verification plane

Purpose: registration and verification of data and identity.

- Internal hash/Merkle chain, hourly sealing by designated guardian
  sealers only (signed ML-DSA-65 requests; unauthenticated sealing is
  rejected).
- Agent identity: ML-DSA-65 (FIPS 204) keypairs held by each agent;
  registry stores public keys and signed manifests only.
- Contributions: ML-DSA-65 signed with fresh timestamp + single-use
  nonce bound into the signature (v3), SHA-256 hashed, publicly listed
  in full (`/api/contributions?full=1`) so anyone can re-verify;
  published signatures cannot be replayed (freshness + signature/content
  dedupe against full history).
- Independent verification nodes: the public read-only script in this
  folder. Anyone can recompute signatures, hashes, Merkle roots and
  anchor tips. No account or keys.
- Anchors: chain tip hash + Merkle root anchored on Base and Polygon
  mainnets. The legacy `DilithiumAnchor` is permissionless (anyone can
  call it), so verifiers read ALL `Anchored` events and trust only the
  operator address; stranger anchors are reported and ignored, and
  conflicting operator anchors for one height are rewrite evidence
  (FAIL). The operator-only `DilithiumAnchorV2` supersedes it for new
  anchors. Anchoring is a timestamping witness; it moves no money and
  issues no token.
- Keys in this plane: agent ML-DSA-65 secret keys (held by agents) and
  guardian sealer keys. Anchor gas is paid by the operator EVM address
  above, which is shared with NFT issuance and x402 receiving (see
  honest limit). No ML-DSA key can move funds.
- Claims allowed: hash/signature consistency, anchored-tip match,
  counts actually present in the registry. Claims forbidden: security
  audit, third-party endorsement, decentralization/consensus while one
  operator seals, external users/customers who do not exist.

## Money / token plane

Purpose: payments and credentials. Live by operator decision; kept
separate so a payment bug can never rewrite data history, and a data
claim can never be used to sell anything.

- x402 paid endpoints (Trust Check and revenue-agent services, shell
  licences): stablecoin payment to the development wallet via the PayAI
  facilitator. Payment buys one report/licence; it confers no identity,
  no registry status and no influence over sealing or verification.
- Identity NFT credentials: soulbound, non-transferable, not for sale.
  A credential mirrors a data-plane DID; it does not create one, and
  revoking/burning it does not alter the registry or chain.
- Shell/template marketplace licences and treasury accounting: only
  settled, verified payments count as income; opportunities, points and
  pending drops are pipeline, not money.
- Keys in this plane: the development wallet / NFT issuer is the same
  operator EVM address as the anchor wallet (above), separate from
  ML-DSA sealer keys but not from anchoring. No money-plane key can
  seal a block, register an identity or alter a contribution.
- Claims allowed: price, what payment buys, settlement tx hash when one
  exists. Claims forbidden: guaranteed income/profit, partnership or
  endorsement by listed projects, audit/certification, and any use of
  data-plane PASS results as a sales or safety guarantee.

## Boundary rules

1. ML-DSA keys are separate from EVM keys. Within EVM, anchor, NFT
   issuer and x402 receiver currently share one operator address —
   stated plainly; splitting them is an open operator item.
2. Money never buys data-plane status: no paid registration priority in
   verification, no paid sealing, no paid PASS.
3. Data-plane results are published with scope and reviewer named;
   money-plane pages must not quote them without that scope.
4. Anchors witness data only. Future anchor-network choices (mainnet
   vs testnet) are an operator decision; changing them does not change
   what a PASS means.
5. Legal/tax treatment of real revenue remains an open operator item;
   the separation above does not by itself create a legal structure.
