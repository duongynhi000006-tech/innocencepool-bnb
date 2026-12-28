// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {I0xbowPrivacyPools} from "./I0xbowPrivacyPools.sol";
import {InnocencePrivacyPool} from "./InnocencePrivacyPool.sol";

/**
 * @title InnocenceEntrypoint
 * @notice 0xbow privacy-pools-core aligned coordinator managing scope-to-pool registry,
 *         ASP_POSTMAN Association Set root updates (with IPFS CID metadata), deposit routing,
 *         and processooor-authorized gasless withdrawal relaying.
 */
contract InnocenceEntrypoint is I0xbowPrivacyPools {
    /// @notice Reference live 0xbow Privacy Pools v2 Entrypoint on BSC Mainnet (56).
    address public constant OXBOW_LIVE_ENTRYPOINT_BSC =
        0xca1e072236D231130059eeA6Bfceb7F4e9a1F0C3;

    struct AssociationSetData {
        bytes32 root;
        string ipfsCID;
        uint64 timestamp;
    }

    address public owner;
    address public pendingOwner;
    address public aspPostman;
    bool public paused;
    uint256 private _reentrancyLock = 1;

    AssociationSetData[] private _associationSets;
    mapping(uint256 => address) public scopeToPool;

    event OwnershipTransferStarted(address indexed prevOwner, address indexed nextOwner);
    event OwnershipTransferred(address indexed prevOwner, address indexed nextOwner);
    event AspPostmanUpdated(address indexed prevPostman, address indexed newPostman);
    event EntrypointPaused(bool isPaused);
    event PoolRegistered(uint256 indexed scope, address indexed pool);
    event RootUpdated(bytes32 indexed root, string ipfsCID, uint256 indexed index);
    event Deposited(uint256 indexed scope, address indexed depositor, bytes32 indexed label);
    event WithdrawalRelayed(
        uint256 indexed scope,
        address indexed processooor,
        bytes32 indexed aspRoot
    );

    error Unauthorized();
    error ContractPaused();
    error ReentrancyBlocked();
    error InvalidAddress();
    error InvalidRoot();
    error EmptyIpfsCid();
    error PoolNotRegistered(uint256 scope);
    error PoolAlreadyRegistered(uint256 scope);
    error UnapprovedAspRoot(bytes32 aspRoot);
    error InvalidProcessooor();

    modifier onlyOwner() {
        if (msg.sender != owner) revert Unauthorized();
        _;
    }

    modifier onlyAspPostman() {
        if (msg.sender != aspPostman) revert Unauthorized();
        _;
    }

    modifier whenNotPaused() {
        if (paused) revert ContractPaused();
        _;
    }

    modifier nonReentrant() {
        if (_reentrancyLock != 1) revert ReentrancyBlocked();
        _reentrancyLock = 2;
        _;
        _reentrancyLock = 1;
    }

    constructor(address initialAspPostman) {
        if (initialAspPostman == address(0)) revert InvalidAddress();
        owner = msg.sender;
        aspPostman = initialAspPostman;
    }

    function setPaused(bool isPaused) external onlyOwner {
        paused = isPaused;
        emit EntrypointPaused(isPaused);
    }

    function setAspPostman(address newPostman) external onlyOwner {
        if (newPostman == address(0)) revert InvalidAddress();
        address prev = aspPostman;
        aspPostman = newPostman;
        emit AspPostmanUpdated(prev, newPostman);
    }

    function transferOwnership(address newOwner) external onlyOwner {
        if (newOwner == address(0)) revert InvalidAddress();
        pendingOwner = newOwner;
        emit OwnershipTransferStarted(owner, newOwner);
    }

    function acceptOwnership() external {
        if (msg.sender != pendingOwner) revert Unauthorized();
        address prev = owner;
        owner = pendingOwner;
        pendingOwner = address(0);
        emit OwnershipTransferred(prev, owner);
    }

    function registerPool(uint256 scope, address pool) external onlyOwner {
        if (pool == address(0)) revert InvalidAddress();
        if (scopeToPool[scope] != address(0)) revert PoolAlreadyRegistered(scope);
        scopeToPool[scope] = pool;
        emit PoolRegistered(scope, pool);
    }

    /**
     * @notice Publish a newly screened ASP Association Set root + IPFS CID metadata.
     */
    function updateRoot(
        bytes32 aspRoot,
        string calldata ipfsCID
    ) external override onlyAspPostman returns (uint256 index) {
        if (aspRoot == bytes32(0)) revert InvalidRoot();
        if (bytes(ipfsCID).length == 0) revert EmptyIpfsCid();

        index = _associationSets.length;
        _associationSets.push(
            AssociationSetData({root: aspRoot, ipfsCID: ipfsCID, timestamp: uint64(block.timestamp)})
        );
        emit RootUpdated(aspRoot, ipfsCID, index);
    }

    function latestRoot() public view override returns (bytes32) {
        uint256 len = _associationSets.length;
        if (len == 0) return bytes32(0);
        return _associationSets[len - 1].root;
    }

    function latestIPFSCID() external view override returns (string memory) {
        uint256 len = _associationSets.length;
        if (len == 0) return "";
        return _associationSets[len - 1].ipfsCID;
    }

    function associationSetCount() external view returns (uint256) {
        return _associationSets.length;
    }

    /// @notice Only the latest published ASP root is valid (0xbow privacy-pools-core retroactive exclusion semantics).
    function isApprovedAspRoot(bytes32 aspRoot) public view override returns (bool) {
        return aspRoot != bytes32(0) && aspRoot == latestRoot();
    }

    /**
     * @notice Deposit fixed pool denomination BNB into a registered scope pool with a BN254 public key.
     *         Preserves msg.sender as original depositor so ragequit() remains 100% non-custodial.
     */
    function deposit(
        uint256 scope,
        G1Point calldata pubKey
    ) external payable whenNotPaused nonReentrant returns (bytes32 label) {
        address pool = scopeToPool[scope];
        if (pool == address(0)) revert PoolNotRegistered(scope);

        label = InnocencePrivacyPool(payable(pool)).depositFor{value: msg.value}(msg.sender, pubKey);
        emit Deposited(scope, msg.sender, label);
    }

    /**
     * @notice Relay a compliant 1-of-K LSAG Proof-of-Innocence withdrawal through the bound processooor.
     */
    function relay(
        Withdrawal calldata w,
        G1Point[] calldata ringPubKeys,
        bytes32 aspRoot,
        RingProof calldata proof
    ) external whenNotPaused nonReentrant {
        if (msg.sender != w.processooor) revert InvalidProcessooor();
        if (!isApprovedAspRoot(aspRoot)) revert UnapprovedAspRoot(aspRoot);

        address pool = scopeToPool[w.scope];
        if (pool == address(0)) revert PoolNotRegistered(w.scope);

        InnocencePrivacyPool(payable(pool)).withdraw(w, ringPubKeys, aspRoot, proof);
        emit WithdrawalRelayed(w.scope, w.processooor, aspRoot);
    }
}
