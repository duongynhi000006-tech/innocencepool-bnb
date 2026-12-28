// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {I0xbowPrivacyPools} from "../src/I0xbowPrivacyPools.sol";
import {InnocenceEntrypoint} from "../src/InnocenceEntrypoint.sol";
import {InnocencePoolVerifier} from "../src/InnocencePoolVerifier.sol";
import {InnocencePrivacyPool} from "../src/InnocencePrivacyPool.sol";
import {GeneratedVectors} from "./GeneratedVectors.sol";

interface Vm {
    function chainId(uint256 newChainId) external;
    function deal(address account, uint256 newBalance) external;
    function prank(address msgSender) external;
    function etch(address target, bytes calldata newRuntimeBytecode) external;
    function expectRevert(bytes4 revertSelector) external;
    function expectRevert(bytes calldata revertData) external;
}

contract ReentrantRagequitAttacker {
    InnocencePrivacyPool public immutable pool;
    uint256 public reentryAttempts;
    bool public reentryReverted;
    bytes4 public reentrySelector;

    bytes32 private _label;
    I0xbowPrivacyPools.G1Point private _ki;
    I0xbowPrivacyPools.RagequitProof private _dleq;

    constructor(InnocencePrivacyPool _pool) {
        pool = _pool;
    }

    function arm(
        bytes32 label,
        I0xbowPrivacyPools.G1Point memory ki,
        I0xbowPrivacyPools.RagequitProof memory dleq
    ) external {
        _label = label;
        _ki = ki;
        _dleq = dleq;
    }

    receive() external payable {
        if (reentryAttempts == 0) {
            reentryAttempts = 1;
            try pool.ragequit(_label, _ki, _dleq) {
                reentryReverted = false;
            } catch (bytes memory errData) {
                reentryReverted = true;
                if (errData.length >= 4) {
                    reentrySelector = bytes4(errData);
                }
            }
        }
    }
}

contract InnocencePoolTest {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    InnocenceEntrypoint internal entrypoint;
    InnocencePrivacyPool internal pool;
    address internal constant ASP_POSTMAN = address(0xA59057);
    string internal constant ASP_IPFS_CID = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi";

    function _assertEq(uint256 a, uint256 b, string memory m) internal pure {
        require(a == b, m);
    }

    function _assertEq(address a, address b, string memory m) internal pure {
        require(a == b, m);
    }

    function _assertEq(bytes32 a, bytes32 b, string memory m) internal pure {
        require(a == b, m);
    }

    function _assertTrue(bool cond, string memory m) internal pure {
        require(cond, m);
    }

    function _ringPoints() internal pure returns (I0xbowPrivacyPools.G1Point[] memory pts) {
        uint256[8] memory xs = GeneratedVectors.ringPubKeysX();
        uint256[8] memory ys = GeneratedVectors.ringPubKeysY();
        pts = new I0xbowPrivacyPools.G1Point[](8);
        for (uint256 i = 0; i < 8; i++) {
            pts[i] = I0xbowPrivacyPools.G1Point(xs[i], ys[i]);
        }
    }

    function _validWithdrawal() internal pure returns (I0xbowPrivacyPools.Withdrawal memory) {
        return I0xbowPrivacyPools.Withdrawal({
            processooor: GeneratedVectors.PROCESSOOOR,
            scope: GeneratedVectors.SCOPE,
            data: abi.encode(GeneratedVectors.RECIPIENT, GeneratedVectors.FEE_BPS)
        });
    }

    function _validRingProof() internal pure returns (I0xbowPrivacyPools.RingProof memory) {
        return I0xbowPrivacyPools.RingProof({
            keyImage: I0xbowPrivacyPools.G1Point(
                GeneratedVectors.USER_KI_X,
                GeneratedVectors.USER_KI_Y
            ),
            c0: GeneratedVectors.LSAG_C0,
            responses: GeneratedVectors.lsagResponses()
        });
    }

    function setUp() public {
        vm.chainId(GeneratedVectors.CHAIN_ID);
        // Nonce 1 = Entrypoint, Nonce 2 = Pool -> matches GeneratedVectors bit-for-bit!
        entrypoint = new InnocenceEntrypoint(ASP_POSTMAN);
        pool = new InnocencePrivacyPool(
            address(entrypoint),
            GeneratedVectors.SCOPE,
            GeneratedVectors.DENOMINATION_WEI
        );
        _assertEq(address(entrypoint), GeneratedVectors.EXPECTED_ENTRYPOINT, "Entrypoint address mismatch");
        _assertEq(address(pool), GeneratedVectors.EXPECTED_POOL, "Pool address mismatch");

        entrypoint.registerPool(GeneratedVectors.SCOPE, address(pool));

        // 8 clean deposits (nonces 1..8; index 3 / nonce 4 is CLEAN_USER_DEPOSITOR)
        I0xbowPrivacyPools.G1Point[] memory ring = _ringPoints();
        for (uint256 i = 0; i < 8; i++) {
            address dep = i == 3
                ? GeneratedVectors.CLEAN_USER_DEPOSITOR
                : address(uint160(0x1000 + i));
            vm.deal(dep, 1 ether);
            vm.prank(dep);
            bytes32 lbl = entrypoint.deposit{value: GeneratedVectors.DENOMINATION_WEI}(
                GeneratedVectors.SCOPE,
                ring[i]
            );
            if (i == 3) {
                _assertEq(lbl, GeneratedVectors.USER_LABEL, "User deposit label mismatch");
            }
        }

        // 9th deposit is an exploit-tainted depositor EXCLUDED from ASP clean root!
        vm.deal(GeneratedVectors.EXCLUDED_DEPOSITOR, 1 ether);
        vm.prank(GeneratedVectors.EXCLUDED_DEPOSITOR);
        bytes32 exLbl = entrypoint.deposit{value: GeneratedVectors.DENOMINATION_WEI}(
            GeneratedVectors.SCOPE,
            I0xbowPrivacyPools.G1Point(
                GeneratedVectors.EXCLUDED_PK_X,
                GeneratedVectors.EXCLUDED_PK_Y
            )
        );
        _assertEq(exLbl, GeneratedVectors.EXCLUDED_LABEL, "Excluded deposit label mismatch");

        // ASP_POSTMAN publishes clean 8-member ASP root + IPFS CID (excluding 9th deposit!)
        vm.prank(ASP_POSTMAN);
        entrypoint.updateRoot(GeneratedVectors.ASP_ROOT, ASP_IPFS_CID);
    }

    function test01_CrossLanguageGeneratorsAspRootAndContextBitExactParity() public view {
        _assertEq(InnocencePoolVerifier.H_IMAGE_X, GeneratedVectors.H_IMAGE_X, "H_IMAGE_X mismatch");
        _assertEq(InnocencePoolVerifier.H_IMAGE_Y, GeneratedVectors.H_IMAGE_Y, "H_IMAGE_Y mismatch");
        _assertEq(
            InnocencePoolVerifier.computeAspRingRoot(_ringPoints()),
            GeneratedVectors.ASP_ROOT,
            "ASP root mismatch"
        );
        _assertEq(entrypoint.latestRoot(), GeneratedVectors.ASP_ROOT, "Latest ASP root mismatch");
        _assertEq(
            InnocencePoolVerifier.computeWithdrawalContextHash(
                GeneratedVectors.CHAIN_ID,
                address(pool),
                GeneratedVectors.SCOPE,
                GeneratedVectors.PROCESSOOOR,
                GeneratedVectors.RECIPIENT,
                GeneratedVectors.FEE_BPS
            ),
            GeneratedVectors.WITHDRAWAL_CTX_HASH,
            "Withdrawal context hash mismatch"
        );
    }

    function test02_True1of8LsagProofOfInnocenceRelaySettlesToFreshZeroBnbWallet() public {
        _assertEq(GeneratedVectors.RECIPIENT.balance, 0, "Recipient starts with 0 BNB");
        _assertEq(GeneratedVectors.PROCESSOOOR.balance, 0, "Processooor starts with 0 BNB");

        vm.prank(GeneratedVectors.PROCESSOOOR);
        entrypoint.relay(
            _validWithdrawal(),
            _ringPoints(),
            GeneratedVectors.ASP_ROOT,
            _validRingProof()
        );

        uint256 fee = (GeneratedVectors.DENOMINATION_WEI * GeneratedVectors.FEE_BPS) / 10_000;
        uint256 net = GeneratedVectors.DENOMINATION_WEI - fee;
        _assertEq(GeneratedVectors.RECIPIENT.balance, net, "Fresh stealth recipient net BNB mismatch");
        _assertEq(GeneratedVectors.PROCESSOOOR.balance, fee, "Processooor fee BNB mismatch");
        _assertTrue(
            pool.spentNullifiers(GeneratedVectors.USER_NULLIFIER_HASH),
            "Key image nullifier must be marked spent"
        );
        _assertEq(pool.totalPrivateWithdrawals(), 1, "Private withdrawal counter mismatch");
    }

    function test03_PrivateWithdrawalDoubleSpendReverts() public {
        vm.prank(GeneratedVectors.PROCESSOOOR);
        entrypoint.relay(
            _validWithdrawal(),
            _ringPoints(),
            GeneratedVectors.ASP_ROOT,
            _validRingProof()
        );

        vm.prank(GeneratedVectors.PROCESSOOOR);
        vm.expectRevert(
            abi.encodeWithSelector(
                InnocencePrivacyPool.NullifierAlreadySpent.selector,
                GeneratedVectors.USER_NULLIFIER_HASH
            )
        );
        entrypoint.relay(
            _validWithdrawal(),
            _ringPoints(),
            GeneratedVectors.ASP_ROOT,
            _validRingProof()
        );
    }

    function test04_CrossPathDoubleSpendRelayThenRagequitReverts() public {
        // User withdraws privately via 1-of-8 LSAG first
        vm.prank(GeneratedVectors.PROCESSOOOR);
        entrypoint.relay(
            _validWithdrawal(),
            _ringPoints(),
            GeneratedVectors.ASP_ROOT,
            _validRingProof()
        );

        // User then tries to ALSO ragequit their original deposit -> BLOCKED by shared Key Image nullifier!
        vm.prank(GeneratedVectors.CLEAN_USER_DEPOSITOR);
        vm.expectRevert(
            abi.encodeWithSelector(
                InnocencePrivacyPool.NullifierAlreadySpent.selector,
                GeneratedVectors.USER_NULLIFIER_HASH
            )
        );
        pool.ragequit(
            GeneratedVectors.USER_LABEL,
            I0xbowPrivacyPools.G1Point(GeneratedVectors.USER_KI_X, GeneratedVectors.USER_KI_Y),
            I0xbowPrivacyPools.RagequitProof(
                I0xbowPrivacyPools.G1Point(GeneratedVectors.USER_RQ_RG_X, GeneratedVectors.USER_RQ_RG_Y),
                I0xbowPrivacyPools.G1Point(GeneratedVectors.USER_RQ_RH_X, GeneratedVectors.USER_RQ_RH_Y),
                GeneratedVectors.USER_RQ_S
            )
        );
    }

    function test05_CrossPathDoubleSpendRagequitThenRelayReverts() public {
        // User calls ragequit() FIRST
        uint256 beforeBal = GeneratedVectors.CLEAN_USER_DEPOSITOR.balance;
        vm.prank(GeneratedVectors.CLEAN_USER_DEPOSITOR);
        pool.ragequit(
            GeneratedVectors.USER_LABEL,
            I0xbowPrivacyPools.G1Point(GeneratedVectors.USER_KI_X, GeneratedVectors.USER_KI_Y),
            I0xbowPrivacyPools.RagequitProof(
                I0xbowPrivacyPools.G1Point(GeneratedVectors.USER_RQ_RG_X, GeneratedVectors.USER_RQ_RG_Y),
                I0xbowPrivacyPools.G1Point(GeneratedVectors.USER_RQ_RH_X, GeneratedVectors.USER_RQ_RH_Y),
                GeneratedVectors.USER_RQ_S
            )
        );
        _assertEq(
            GeneratedVectors.CLEAN_USER_DEPOSITOR.balance - beforeBal,
            GeneratedVectors.DENOMINATION_WEI,
            "Ragequit must return 100% denomination"
        );

        // User then tries to replay private LSAG against existing aspRoot -> BLOCKED by shared Key Image!
        vm.prank(GeneratedVectors.PROCESSOOOR);
        vm.expectRevert(
            abi.encodeWithSelector(
                InnocencePrivacyPool.NullifierAlreadySpent.selector,
                GeneratedVectors.USER_NULLIFIER_HASH
            )
        );
        entrypoint.relay(
            _validWithdrawal(),
            _ringPoints(),
            GeneratedVectors.ASP_ROOT,
            _validRingProof()
        );
    }

    function test06_ExcludedIllicitDepositorRecoversFundsViaNonCustodialRagequitEvenWhenEntrypointPaused() public {
        // Pause Entrypoint to prove ragequit() is 100% unstoppable & non-custodial!
        entrypoint.setPaused(true);

        uint256 beforeBal = GeneratedVectors.EXCLUDED_DEPOSITOR.balance;
        vm.prank(GeneratedVectors.EXCLUDED_DEPOSITOR);
        pool.ragequit(
            GeneratedVectors.EXCLUDED_LABEL,
            I0xbowPrivacyPools.G1Point(
                GeneratedVectors.EXCLUDED_KI_X,
                GeneratedVectors.EXCLUDED_KI_Y
            ),
            I0xbowPrivacyPools.RagequitProof(
                I0xbowPrivacyPools.G1Point(
                    GeneratedVectors.EXCLUDED_RQ_RG_X,
                    GeneratedVectors.EXCLUDED_RQ_RG_Y
                ),
                I0xbowPrivacyPools.G1Point(
                    GeneratedVectors.EXCLUDED_RQ_RH_X,
                    GeneratedVectors.EXCLUDED_RQ_RH_Y
                ),
                GeneratedVectors.EXCLUDED_RQ_S
            )
        );

        _assertEq(
            GeneratedVectors.EXCLUDED_DEPOSITOR.balance - beforeBal,
            GeneratedVectors.DENOMINATION_WEI,
            "Excluded depositor must recover 100% BNB via ragequit"
        );
        _assertTrue(
            pool.spentNullifiers(GeneratedVectors.EXCLUDED_NULLIFIER_HASH),
            "Excluded nullifier must be marked spent"
        );
        _assertEq(pool.totalRagequits(), 1, "Ragequit counter mismatch");
    }

    function test07_UnapprovedAspRootContainingExcludedDepositReverts() public {
        I0xbowPrivacyPools.G1Point[] memory tamperedRing = _ringPoints();
        tamperedRing[0] = I0xbowPrivacyPools.G1Point(
            GeneratedVectors.EXCLUDED_PK_X,
            GeneratedVectors.EXCLUDED_PK_Y
        );
        bytes32 forgedRoot = InnocencePoolVerifier.computeAspRingRoot(tamperedRing);

        vm.prank(GeneratedVectors.PROCESSOOOR);
        vm.expectRevert(
            abi.encodeWithSelector(InnocenceEntrypoint.UnapprovedAspRoot.selector, forgedRoot)
        );
        entrypoint.relay(_validWithdrawal(), tamperedRing, forgedRoot, _validRingProof());
    }

    function test08_RecipientFrontrunSwapReverts() public {
        I0xbowPrivacyPools.Withdrawal memory w = I0xbowPrivacyPools.Withdrawal({
            processooor: GeneratedVectors.PROCESSOOOR,
            scope: GeneratedVectors.SCOPE,
            data: abi.encode(address(0xDEAD), GeneratedVectors.FEE_BPS)
        });

        vm.prank(GeneratedVectors.PROCESSOOOR);
        vm.expectRevert(InnocencePrivacyPool.InvalidRingProofOfInnocence.selector);
        entrypoint.relay(w, _ringPoints(), GeneratedVectors.ASP_ROOT, _validRingProof());
    }

    function test09_RelayerFeeHikeWithinCapAndOverCapRevert() public {
        // In-cap hike (50 -> 150 bps) breaks LSAG challenge binding
        I0xbowPrivacyPools.Withdrawal memory wInCap = I0xbowPrivacyPools.Withdrawal({
            processooor: GeneratedVectors.PROCESSOOOR,
            scope: GeneratedVectors.SCOPE,
            data: abi.encode(GeneratedVectors.RECIPIENT, uint16(150))
        });
        vm.prank(GeneratedVectors.PROCESSOOOR);
        vm.expectRevert(InnocencePrivacyPool.InvalidRingProofOfInnocence.selector);
        entrypoint.relay(wInCap, _ringPoints(), GeneratedVectors.ASP_ROOT, _validRingProof());

        // Over-cap hike (201 bps > 200 cap) reverts FeeTooHigh
        I0xbowPrivacyPools.Withdrawal memory wOverCap = I0xbowPrivacyPools.Withdrawal({
            processooor: GeneratedVectors.PROCESSOOOR,
            scope: GeneratedVectors.SCOPE,
            data: abi.encode(GeneratedVectors.RECIPIENT, uint16(201))
        });
        vm.prank(GeneratedVectors.PROCESSOOOR);
        vm.expectRevert(abi.encodeWithSelector(InnocencePrivacyPool.FeeTooHigh.selector, uint16(201)));
        entrypoint.relay(wOverCap, _ringPoints(), GeneratedVectors.ASP_ROOT, _validRingProof());
    }

    function test10_UnauthorizedProcessooorHijackReverts() public {
        vm.prank(address(0x9999));
        vm.expectRevert(InnocenceEntrypoint.InvalidProcessooor.selector);
        entrypoint.relay(
            _validWithdrawal(),
            _ringPoints(),
            GeneratedVectors.ASP_ROOT,
            _validRingProof()
        );
    }

    function test11_CrossChainReplayOnBscMainnetReverts() public {
        vm.chainId(56);
        vm.prank(GeneratedVectors.PROCESSOOOR);
        vm.expectRevert(InnocencePrivacyPool.InvalidRingProofOfInnocence.selector);
        entrypoint.relay(
            _validWithdrawal(),
            _ringPoints(),
            GeneratedVectors.ASP_ROOT,
            _validRingProof()
        );
    }

    function test12_OffCurveKeyImageForgeryReverts() public {
        I0xbowPrivacyPools.RingProof memory bad = _validRingProof();
        bad.keyImage.y += 1;
        vm.prank(GeneratedVectors.PROCESSOOOR);
        vm.expectRevert(InnocencePrivacyPool.InvalidRingProofOfInnocence.selector);
        entrypoint.relay(_validWithdrawal(), _ringPoints(), GeneratedVectors.ASP_ROOT, bad);
    }

    function test13_NonDepositorCannotRagequitAnotherUsersDeposit() public {
        vm.prank(address(0xBAD1));
        vm.expectRevert(InnocencePrivacyPool.OnlyOriginalDepositor.selector);
        pool.ragequit(
            GeneratedVectors.EXCLUDED_LABEL,
            I0xbowPrivacyPools.G1Point(
                GeneratedVectors.EXCLUDED_KI_X,
                GeneratedVectors.EXCLUDED_KI_Y
            ),
            I0xbowPrivacyPools.RagequitProof(
                I0xbowPrivacyPools.G1Point(
                    GeneratedVectors.EXCLUDED_RQ_RG_X,
                    GeneratedVectors.EXCLUDED_RQ_RG_Y
                ),
                I0xbowPrivacyPools.G1Point(
                    GeneratedVectors.EXCLUDED_RQ_RH_X,
                    GeneratedVectors.EXCLUDED_RQ_RH_Y
                ),
                GeneratedVectors.EXCLUDED_RQ_S
            )
        );
    }

    function test14_TamperedRagequitDleqScalarReverts() public {
        vm.prank(GeneratedVectors.EXCLUDED_DEPOSITOR);
        vm.expectRevert(InnocencePrivacyPool.InvalidRagequitDleq.selector);
        pool.ragequit(
            GeneratedVectors.EXCLUDED_LABEL,
            I0xbowPrivacyPools.G1Point(
                GeneratedVectors.EXCLUDED_KI_X,
                GeneratedVectors.EXCLUDED_KI_Y
            ),
            I0xbowPrivacyPools.RagequitProof(
                I0xbowPrivacyPools.G1Point(
                    GeneratedVectors.EXCLUDED_RQ_RG_X,
                    GeneratedVectors.EXCLUDED_RQ_RG_Y
                ),
                I0xbowPrivacyPools.G1Point(
                    GeneratedVectors.EXCLUDED_RQ_RH_X,
                    GeneratedVectors.EXCLUDED_RQ_RH_Y
                ),
                GeneratedVectors.EXCLUDED_RQ_S + 1
            )
        );
    }

    function test15_InvalidDepositDenominationAndDuplicatePubKeyRevert() public {
        I0xbowPrivacyPools.G1Point[] memory ring = _ringPoints();
        vm.deal(address(0x5555), 1 ether);

        vm.prank(address(0x5555));
        vm.expectRevert(
            abi.encodeWithSelector(
                InnocencePrivacyPool.InvalidDenomination.selector,
                0.05 ether,
                GeneratedVectors.DENOMINATION_WEI
            )
        );
        entrypoint.deposit{value: 0.05 ether}(GeneratedVectors.SCOPE, ring[0]);

        vm.prank(address(0x5555));
        vm.expectRevert(InnocencePrivacyPool.DuplicatePublicKey.selector);
        entrypoint.deposit{value: GeneratedVectors.DENOMINATION_WEI}(GeneratedVectors.SCOPE, ring[0]);
    }

    function test16_AspPostmanRoleAndTwoStepOwnershipGuard() public {
        vm.prank(address(0xBAD2));
        vm.expectRevert(InnocenceEntrypoint.Unauthorized.selector);
        entrypoint.updateRoot(keccak256("forged"), "bafyfake");

        address nextOwner = address(0x0A11CE);
        entrypoint.transferOwnership(nextOwner);
        vm.prank(address(0xBAD2));
        vm.expectRevert(InnocenceEntrypoint.Unauthorized.selector);
        entrypoint.acceptOwnership();

        vm.prank(nextOwner);
        entrypoint.acceptOwnership();
        _assertEq(entrypoint.owner(), nextOwner, "2-step ownership failed");
    }

    function test17_ExactPoolBnbSolvencyBalanceMatchesOutstandingDeposits() public {
        // 9 deposits = 0.90 BNB total in pool initially
        _assertEq(address(pool).balance, 0.9 ether, "Initial pool balance mismatch");

        // 1 private LSAG withdrawal + 1 excluded ragequit -> exactly 0.70 BNB left (0 wei leaked!)
        vm.prank(GeneratedVectors.PROCESSOOOR);
        entrypoint.relay(
            _validWithdrawal(),
            _ringPoints(),
            GeneratedVectors.ASP_ROOT,
            _validRingProof()
        );
        vm.prank(GeneratedVectors.EXCLUDED_DEPOSITOR);
        pool.ragequit(
            GeneratedVectors.EXCLUDED_LABEL,
            I0xbowPrivacyPools.G1Point(
                GeneratedVectors.EXCLUDED_KI_X,
                GeneratedVectors.EXCLUDED_KI_Y
            ),
            I0xbowPrivacyPools.RagequitProof(
                I0xbowPrivacyPools.G1Point(
                    GeneratedVectors.EXCLUDED_RQ_RG_X,
                    GeneratedVectors.EXCLUDED_RQ_RG_Y
                ),
                I0xbowPrivacyPools.G1Point(
                    GeneratedVectors.EXCLUDED_RQ_RH_X,
                    GeneratedVectors.EXCLUDED_RQ_RH_Y
                ),
                GeneratedVectors.EXCLUDED_RQ_S
            )
        );
        _assertEq(address(pool).balance, 0.7 ether, "Exact 0-leak BNB conservation check");
        _assertEq(address(entrypoint).balance, 0, "Entrypoint must hold 0 BNB");
    }

    function test18_LiveVmEtchReentrancyOnRagequitBlockedByReentrancyGuard() public {
        ReentrantRagequitAttacker tpl = new ReentrantRagequitAttacker(pool);
        address payable exDep = payable(GeneratedVectors.EXCLUDED_DEPOSITOR);
        vm.etch(exDep, address(tpl).code);
        ReentrantRagequitAttacker attacker = ReentrantRagequitAttacker(exDep);

        I0xbowPrivacyPools.G1Point memory ki = I0xbowPrivacyPools.G1Point(
            GeneratedVectors.EXCLUDED_KI_X,
            GeneratedVectors.EXCLUDED_KI_Y
        );
        I0xbowPrivacyPools.RagequitProof memory dleq = I0xbowPrivacyPools.RagequitProof(
            I0xbowPrivacyPools.G1Point(
                GeneratedVectors.EXCLUDED_RQ_RG_X,
                GeneratedVectors.EXCLUDED_RQ_RG_Y
            ),
            I0xbowPrivacyPools.G1Point(
                GeneratedVectors.EXCLUDED_RQ_RH_X,
                GeneratedVectors.EXCLUDED_RQ_RH_Y
            ),
            GeneratedVectors.EXCLUDED_RQ_S
        );
        attacker.arm(GeneratedVectors.EXCLUDED_LABEL, ki, dleq);

        vm.prank(exDep);
        pool.ragequit(GeneratedVectors.EXCLUDED_LABEL, ki, dleq);

        _assertEq(attacker.reentryAttempts(), 1, "Attacker receive() must have re-entered");
        _assertTrue(attacker.reentryReverted(), "Re-entrant ragequit must revert");
        _assertEq(
            uint256(uint32(attacker.reentrySelector())),
            uint256(uint32(InnocencePrivacyPool.ReentrancyBlocked.selector)),
            "Must revert specifically with ReentrancyBlocked"
        );
    }

    function test19_SupersededAspRootAfterUpdateReverts() public {
        _assertTrue(
            entrypoint.isApprovedAspRoot(GeneratedVectors.ASP_ROOT),
            "Initial ASP root must be approved"
        );

        bytes32 updatedRoot = keccak256("InnocencePool:AspRoot:v2:RetroactiveExclusion");
        vm.prank(ASP_POSTMAN);
        entrypoint.updateRoot(updatedRoot, "bafybeihretroactiveexclusionrootv2cid");

        _assertTrue(
            !entrypoint.isApprovedAspRoot(GeneratedVectors.ASP_ROOT),
            "Superseded ASP root must immediately become unapproved"
        );
        _assertTrue(
            entrypoint.isApprovedAspRoot(updatedRoot),
            "Latest ASP root must be approved"
        );

        vm.prank(GeneratedVectors.PROCESSOOOR);
        vm.expectRevert(
            abi.encodeWithSelector(
                InnocenceEntrypoint.UnapprovedAspRoot.selector,
                GeneratedVectors.ASP_ROOT
            )
        );
        entrypoint.relay(
            _validWithdrawal(),
            _ringPoints(),
            GeneratedVectors.ASP_ROOT,
            _validRingProof()
        );
    }
}
