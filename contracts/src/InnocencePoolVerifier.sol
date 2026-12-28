// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {I0xbowPrivacyPools} from "./I0xbowPrivacyPools.sol";

/**
 * @title InnocencePoolVerifier
 * @notice On-chain BN254 (alt_bn128) True Zero-Knowledge 1-of-K Linkable Ring Signature (LSAG)
 *         Proof-of-Innocence & Non-Custodial Ragequit DLEQ verifier using native EVM 0x06/0x07 precompiles.
 * @dev Exact bit-for-bit parity with src/bn254Lsag.ts.
 */
library InnocencePoolVerifier {
    uint256 internal constant BN254_P =
        21888242871839275222246405745257275088696311157297823662689037894645226208583;
    uint256 internal constant BN254_Q =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    uint256 internal constant G_X = 1;
    uint256 internal constant G_Y = 2;

    /// @dev Nothing-up-my-sleeve generator H_IMAGE = hashToBn254G1("InnocencePool:BN254:H_IMAGE:v1").
    uint256 internal constant H_IMAGE_X =
        0x03f49fab1e7779d3bad413e8b769c4c211b9d3ef17dfa08c37a74af9b3eaaee6;
    uint256 internal constant H_IMAGE_Y =
        0x0489b198a392e4bd60ddde57fc66e965023f378eaedb4d5b8e8a32c683e3c8fc;

    uint256 internal constant MIN_RING_SIZE = 2;
    uint256 internal constant MAX_RING_SIZE = 16;

    error EcAddFailed();
    error EcMulFailed();

    function isOnCurve(I0xbowPrivacyPools.G1Point memory pt) internal pure returns (bool) {
        if (pt.x == 0 || pt.x >= BN254_P || pt.y == 0 || pt.y >= BN254_P) return false;
        uint256 lhs = mulmod(pt.y, pt.y, BN254_P);
        uint256 rhs = addmod(mulmod(mulmod(pt.x, pt.x, BN254_P), pt.x, BN254_P), 3, BN254_P);
        return lhs == rhs;
    }

    function ecAdd(
        I0xbowPrivacyPools.G1Point memory a,
        I0xbowPrivacyPools.G1Point memory b
    ) internal view returns (I0xbowPrivacyPools.G1Point memory r) {
        uint256[4] memory input;
        input[0] = a.x;
        input[1] = a.y;
        input[2] = b.x;
        input[3] = b.y;
        bool ok;
        assembly {
            ok := staticcall(gas(), 0x06, input, 0x80, r, 0x40)
        }
        if (!ok) revert EcAddFailed();
    }

    function ecMul(
        I0xbowPrivacyPools.G1Point memory pt,
        uint256 scalar
    ) internal view returns (I0xbowPrivacyPools.G1Point memory r) {
        uint256[3] memory input;
        input[0] = pt.x;
        input[1] = pt.y;
        input[2] = scalar;
        bool ok;
        assembly {
            ok := staticcall(gas(), 0x07, input, 0x60, r, 0x40)
        }
        if (!ok) revert EcMulFailed();
    }

    function computeNullifierHash(
        I0xbowPrivacyPools.G1Point memory keyImage
    ) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(keyImage.x, keyImage.y));
    }

    function computeDepositLabel(uint256 scope, uint256 nonce) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("InnocencePool:Label:v1", scope, nonce));
    }

    function computeAspRingRoot(
        I0xbowPrivacyPools.G1Point[] memory ringPubKeys
    ) internal pure returns (bytes32) {
        uint256 k = ringPubKeys.length;
        if (k < MIN_RING_SIZE || k > MAX_RING_SIZE) return bytes32(0);
        bytes32 acc = keccak256(abi.encodePacked("InnocencePool:AspRing:v1"));
        for (uint256 i = 0; i < k; ) {
            if (!isOnCurve(ringPubKeys[i])) return bytes32(0);
            acc = keccak256(abi.encodePacked(acc, ringPubKeys[i].x, ringPubKeys[i].y));
            unchecked {
                ++i;
            }
        }
        return acc;
    }

    function computeWithdrawalContextHash(
        uint256 chainId,
        address pool,
        uint256 scope,
        address processooor,
        address recipient,
        uint16 relayerFeeBps
    ) internal pure returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                "InnocencePool:WithdrawCtx:v1",
                chainId,
                pool,
                scope,
                processooor,
                recipient,
                relayerFeeBps
            )
        );
    }

    function _ringLinkChallenge(
        bytes32 aspRoot,
        bytes32 ctxHash,
        I0xbowPrivacyPools.G1Point memory keyImage,
        I0xbowPrivacyPools.G1Point memory lPt,
        I0xbowPrivacyPools.G1Point memory rPt
    ) private pure returns (uint256) {
        bytes memory head = abi.encodePacked(
            "InnocencePool:LSAG:v1",
            aspRoot,
            ctxHash,
            keyImage.x,
            keyImage.y
        );
        bytes memory tail = abi.encodePacked(lPt.x, lPt.y, rPt.x, rPt.y);
        return uint256(keccak256(bytes.concat(head, tail))) % BN254_Q;
    }

    /**
     * @notice Verify a True Zero-Knowledge 1-of-K BN254 LSAG Proof-of-Innocence.
     *         Hides signer index pi across all K clean ASP-approved deposits while binding
     *         aspRoot, withdrawal context (chainId, pool, scope, processooor, recipient, feeBps), and keyImage.
     */
    function verifyRingProofOfInnocence(
        I0xbowPrivacyPools.G1Point[] memory ringPubKeys,
        bytes32 expectedAspRoot,
        bytes32 ctxHash,
        I0xbowPrivacyPools.RingProof memory proof
    ) internal view returns (bool) {
        uint256 k = ringPubKeys.length;
        if (k < MIN_RING_SIZE || k > MAX_RING_SIZE || proof.responses.length != k) {
            return false;
        }
        if (!isOnCurve(proof.keyImage) || proof.c0 == 0 || proof.c0 >= BN254_Q) {
            return false;
        }

        bytes32 computedRoot = computeAspRingRoot(ringPubKeys);
        if (computedRoot == bytes32(0) || computedRoot != expectedAspRoot) {
            return false;
        }

        I0xbowPrivacyPools.G1Point memory gPt = I0xbowPrivacyPools.G1Point(G_X, G_Y);
        I0xbowPrivacyPools.G1Point memory hPt = I0xbowPrivacyPools.G1Point(H_IMAGE_X, H_IMAGE_Y);
        uint256 c = proof.c0;

        for (uint256 i = 0; i < k; ) {
            uint256 sI = proof.responses[i];
            if (sI == 0 || sI >= BN254_Q) return false;
            I0xbowPrivacyPools.G1Point memory lPt = ecAdd(ecMul(gPt, sI), ecMul(ringPubKeys[i], c));
            I0xbowPrivacyPools.G1Point memory rPt = ecAdd(ecMul(hPt, sI), ecMul(proof.keyImage, c));
            c = _ringLinkChallenge(computedRoot, ctxHash, proof.keyImage, lPt, rPt);
            if (c == 0) return false;
            unchecked {
                ++i;
            }
        }
        return c == proof.c0;
    }

    /**
     * @notice Verify BN254 DLEQ for non-custodial ragequit() proving keyImage == sk * H_IMAGE
     *         for the exact deposit pubKey == sk * G, sharing the nullifier namespace with relay().
     */
    function verifyRagequitDleq(
        uint256 chainId,
        address pool,
        bytes32 label,
        address depositor,
        I0xbowPrivacyPools.G1Point memory pubKey,
        I0xbowPrivacyPools.G1Point memory keyImage,
        I0xbowPrivacyPools.RagequitProof memory rq
    ) internal view returns (bool) {
        if (
            !isOnCurve(pubKey) ||
            !isOnCurve(keyImage) ||
            !isOnCurve(rq.rG) ||
            !isOnCurve(rq.rH)
        ) {
            return false;
        }
        if (rq.s == 0 || rq.s >= BN254_Q) return false;

        bytes memory head = abi.encodePacked(
            "InnocencePool:Ragequit:v1",
            chainId,
            pool,
            label,
            depositor,
            pubKey.x,
            pubKey.y
        );
        bytes memory tail = abi.encodePacked(
            keyImage.x,
            keyImage.y,
            rq.rG.x,
            rq.rG.y,
            rq.rH.x,
            rq.rH.y
        );
        uint256 e = uint256(keccak256(bytes.concat(head, tail))) % BN254_Q;
        if (e == 0) return false;

        I0xbowPrivacyPools.G1Point memory lhs1 = ecMul(I0xbowPrivacyPools.G1Point(G_X, G_Y), rq.s);
        I0xbowPrivacyPools.G1Point memory rhs1 = ecAdd(rq.rG, ecMul(pubKey, e));
        if (lhs1.x != rhs1.x || lhs1.y != rhs1.y) return false;

        I0xbowPrivacyPools.G1Point memory lhs2 = ecMul(
            I0xbowPrivacyPools.G1Point(H_IMAGE_X, H_IMAGE_Y),
            rq.s
        );
        I0xbowPrivacyPools.G1Point memory rhs2 = ecAdd(rq.rH, ecMul(keyImage, e));
        return lhs2.x == rhs2.x && lhs2.y == rhs2.y;
    }
}
