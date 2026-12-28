// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {I0xbowPrivacyPools} from "./I0xbowPrivacyPools.sol";
import {InnocencePoolVerifier} from "./InnocencePoolVerifier.sol";

/**
 * @title InnocencePrivacyPool
 * @notice Fixed-denomination BNB Privacy Pool enforcing True 1-of-K BN254 LSAG Proof-of-Innocence
 *         against ASP-approved Association Sets plus non-custodial ragequit() with shared key-image nullifiers.
 * @dev Guarantees:
 *      - True 1-of-K post-withdrawal unlinkability (signer index pi is NEVER exposed on-chain).
 *      - Excluded illicit deposits cannot withdraw via relay(), yet 100% of funds remain recoverable
 *        by the original depositor via ragequit() — even if Entrypoint is paused!
 *      - Shared Key Image nullifier I = sk * H_IMAGE prevents double-spending across relay() AND ragequit().
 *      - 100% BNB solvency: zero stranded/locked wei after all withdrawals and ragequits complete.
 */
contract InnocencePrivacyPool {
    uint16 public constant MAX_RELAYER_FEE_BPS = 200; // 2.00% hard cap
    uint16 public constant BPS_DENOMINATOR = 10_000;

    /// @notice Reference live 0xbow Privacy Pools v2 PoolVault on BSC Mainnet (56).
    address public constant OXBOW_LIVE_POOL_VAULT_BSC =
        0x0Eb42804BF897662aF851370eaeAdcDBEC1b97ed;

    address public immutable entrypoint;
    uint256 public immutable scope;
    uint256 public immutable denominationWei;

    uint256 private _reentrancyLock = 1;
    uint256 public depositNonce;
    uint256 public totalPrivateWithdrawals;
    uint256 public totalRagequits;

    struct DepositRecord {
        address depositor;
        I0xbowPrivacyPools.G1Point pubKey;
        bool exists;
    }

    mapping(bytes32 => DepositRecord) public depositsByLabel;
    mapping(bytes32 => bool) public spentNullifiers;
    mapping(bytes32 => bool) public pubKeyRegistered;

    event PoolDepositRecorded(
        bytes32 indexed label,
        address indexed depositor,
        uint256 indexed nonce,
        uint256 pubKeyX,
        uint256 pubKeyY
    );
    event PrivateWithdrawalSettled(
        bytes32 indexed nullifierHash,
        bytes32 indexed aspRoot,
        address indexed recipient,
        address processooor,
        uint256 netRecipientWei,
        uint256 relayerFeeWei
    );
    event RagequitSettled(
        bytes32 indexed label,
        bytes32 indexed nullifierHash,
        address indexed depositor,
        uint256 amountWei
    );

    error OnlyEntrypoint();
    error ReentrancyBlocked();
    error InvalidAddress();
    error InvalidDenomination(uint256 sentWei, uint256 expectedWei);
    error InvalidPublicKey();
    error DuplicatePublicKey();
    error ScopeMismatch();
    error FeeTooHigh(uint16 feeBps);
    error UnapprovedAspRoot(bytes32 aspRoot);
    error NullifierAlreadySpent(bytes32 nullifierHash);
    error InvalidRingProofOfInnocence();
    error UnknownDepositLabel(bytes32 label);
    error OnlyOriginalDepositor();
    error InvalidRagequitDleq();
    error NativeTransferFailed(address to);

    modifier onlyEntrypoint() {
        if (msg.sender != entrypoint) revert OnlyEntrypoint();
        _;
    }

    modifier nonReentrant() {
        if (_reentrancyLock != 1) revert ReentrancyBlocked();
        _reentrancyLock = 2;
        _;
        _reentrancyLock = 1;
    }

    constructor(address _entrypoint, uint256 _scope, uint256 _denominationWei) {
        if (_entrypoint == address(0) || _scope == 0 || _denominationWei == 0) {
            revert InvalidAddress();
        }
        entrypoint = _entrypoint;
        scope = _scope;
        denominationWei = _denominationWei;
    }

    function depositFor(
        address depositor,
        I0xbowPrivacyPools.G1Point calldata pubKey
    ) external payable onlyEntrypoint nonReentrant returns (bytes32 label) {
        if (depositor == address(0)) revert InvalidAddress();
        if (msg.value != denominationWei) revert InvalidDenomination(msg.value, denominationWei);
        if (!InnocencePoolVerifier.isOnCurve(pubKey)) revert InvalidPublicKey();

        bytes32 pkHash = keccak256(abi.encodePacked(pubKey.x, pubKey.y));
        if (pubKeyRegistered[pkHash]) revert DuplicatePublicKey();

        uint256 nonce = ++depositNonce;
        label = InnocencePoolVerifier.computeDepositLabel(scope, nonce);

        pubKeyRegistered[pkHash] = true;
        depositsByLabel[label] = DepositRecord({depositor: depositor, pubKey: pubKey, exists: true});

        emit PoolDepositRecorded(label, depositor, nonce, pubKey.x, pubKey.y);
    }

    /**
     * @notice Settle a compliant 1-of-K LSAG Proof-of-Innocence withdrawal via Entrypoint.
     */
    function withdraw(
        I0xbowPrivacyPools.Withdrawal calldata w,
        I0xbowPrivacyPools.G1Point[] calldata ringPubKeys,
        bytes32 aspRoot,
        I0xbowPrivacyPools.RingProof calldata proof
    ) external onlyEntrypoint nonReentrant {
        if (w.scope != scope) revert ScopeMismatch();
        if (!I0xbowPrivacyPools(entrypoint).isApprovedAspRoot(aspRoot)) {
            revert UnapprovedAspRoot(aspRoot);
        }

        (address recipient, uint16 relayerFeeBps) = abi.decode(w.data, (address, uint16));
        if (recipient == address(0) || w.processooor == address(0)) revert InvalidAddress();
        if (relayerFeeBps > MAX_RELAYER_FEE_BPS) revert FeeTooHigh(relayerFeeBps);

        bytes32 nullifierHash = InnocencePoolVerifier.computeNullifierHash(proof.keyImage);
        if (spentNullifiers[nullifierHash]) revert NullifierAlreadySpent(nullifierHash);

        _verifyRingMembershipAndLsag(ringPubKeys, aspRoot, w.processooor, recipient, relayerFeeBps, proof);

        // Effects before interactions (CEI + nonReentrant)
        spentNullifiers[nullifierHash] = true;
        totalPrivateWithdrawals += 1;

        uint256 relayerFeeWei = (denominationWei * relayerFeeBps) / BPS_DENOMINATOR;
        uint256 netRecipientWei = denominationWei - relayerFeeWei;

        (bool okRecip, ) = payable(recipient).call{value: netRecipientWei}("");
        if (!okRecip) revert NativeTransferFailed(recipient);

        if (relayerFeeWei > 0) {
            (bool okRelayer, ) = payable(w.processooor).call{value: relayerFeeWei}("");
            if (!okRelayer) revert NativeTransferFailed(w.processooor);
        }

        emit PrivateWithdrawalSettled(
            nullifierHash,
            aspRoot,
            recipient,
            w.processooor,
            netRecipientWei,
            relayerFeeWei
        );
    }

    function _verifyRingMembershipAndLsag(
        I0xbowPrivacyPools.G1Point[] calldata ringPubKeys,
        bytes32 aspRoot,
        address processooor,
        address recipient,
        uint16 relayerFeeBps,
        I0xbowPrivacyPools.RingProof calldata proof
    ) private view {
        uint256 k = ringPubKeys.length;
        for (uint256 i = 0; i < k; ) {
            bytes32 pkHash = keccak256(abi.encodePacked(ringPubKeys[i].x, ringPubKeys[i].y));
            if (!pubKeyRegistered[pkHash]) revert InvalidRingProofOfInnocence();
            unchecked {
                ++i;
            }
        }
        bytes32 ctxHash = InnocencePoolVerifier.computeWithdrawalContextHash(
            block.chainid,
            address(this),
            scope,
            processooor,
            recipient,
            relayerFeeBps
        );
        if (!InnocencePoolVerifier.verifyRingProofOfInnocence(ringPubKeys, aspRoot, ctxHash, proof)) {
            revert InvalidRingProofOfInnocence();
        }
    }

    /**
     * @notice Non-custodial 0xbow ragequit() escape hatch: ALWAYS callable directly by the original
     *         depositor (even if excluded from ASP or if Entrypoint is paused!).
     *         Shares the exact Key Image nullifier namespace with withdraw() via BN254 DLEQ,
     *         preventing cross-path double-spend!
     */
    function ragequit(
        bytes32 label,
        I0xbowPrivacyPools.G1Point calldata keyImage,
        I0xbowPrivacyPools.RagequitProof calldata dleq
    ) external nonReentrant {
        DepositRecord memory rec = depositsByLabel[label];
        if (!rec.exists) revert UnknownDepositLabel(label);
        if (msg.sender != rec.depositor) revert OnlyOriginalDepositor();

        bytes32 nullifierHash = InnocencePoolVerifier.computeNullifierHash(keyImage);
        if (spentNullifiers[nullifierHash]) revert NullifierAlreadySpent(nullifierHash);

        if (
            !InnocencePoolVerifier.verifyRagequitDleq(
                block.chainid,
                address(this),
                label,
                msg.sender,
                rec.pubKey,
                keyImage,
                dleq
            )
        ) {
            revert InvalidRagequitDleq();
        }

        spentNullifiers[nullifierHash] = true;
        totalRagequits += 1;

        (bool ok, ) = payable(msg.sender).call{value: denominationWei}("");
        if (!ok) revert NativeTransferFailed(msg.sender);

        emit RagequitSettled(label, nullifierHash, msg.sender, denominationWei);
    }
}
