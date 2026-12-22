// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title DilithiumAnchorV2
/// @notice Operator-only successor to DilithiumAnchor (v1 was permissionless:
/// anyone could call anchor(), so a stranger could poison latest()).
/// @dev Only the immutable operator address may anchor. Re-anchoring the same
/// height with a different tip/merkle reverts, and anchoring a lower height
/// than the latest reverts, so conflicting operator anchors cannot be
/// created through this contract. Every accepted anchor emits Anchored;
/// verifiers read ALL events from both v1 and v2 and trust only operator
/// anchors. No funds, no token, no upgradeability, no owner powers beyond
/// anchoring.
contract DilithiumAnchorV2 {
    struct Anchor {
        uint256 height;
        bytes32 tipHash;
        bytes32 merkleRoot;
        uint256 anchoredAt;
        address anchoredBy;
    }

    event Anchored(
        uint256 indexed height,
        bytes32 tipHash,
        bytes32 merkleRoot,
        address indexed anchoredBy
    );

    error NotOperator();
    error ConflictingAnchor(uint256 height);
    error HeightRegression(uint256 height, uint256 latestHeight);

    address public immutable operator;
    Anchor public latest;
    mapping(uint256 => Anchor) public byHeight;

    constructor(address operator_) {
        require(operator_ != address(0), "operator is zero address");
        operator = operator_;
    }

    function anchor(uint256 height, bytes32 tipHash, bytes32 merkleRoot) external {
        if (msg.sender != operator) revert NotOperator();
        Anchor memory existing = byHeight[height];
        if (existing.anchoredBy != address(0)) {
            if (existing.tipHash != tipHash || existing.merkleRoot != merkleRoot) {
                revert ConflictingAnchor(height);
            }
            return; // idempotent re-anchor of identical values
        }
        if (latest.anchoredBy != address(0) && height < latest.height) {
            revert HeightRegression(height, latest.height);
        }
        Anchor memory a = Anchor(height, tipHash, merkleRoot, block.timestamp, msg.sender);
        byHeight[height] = a;
        latest = a;
        emit Anchored(height, tipHash, merkleRoot, msg.sender);
    }
}
