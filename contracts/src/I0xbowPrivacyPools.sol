// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/**
 * @title I0xbowPrivacyPools
 * @notice 0xbow privacy-pools-core aligned interfaces (`Entrypoint`, `Withdrawal{processooor, scope, data}`,
 *         `updateRoot(root, ipfsCID)`, `relay()`, and non-custodial `ragequit()`).
 *         References live BSC Mainnet (56) 0xbow production addresses:
 *         - Entrypoint: 0xca1e072236D231130059eeA6Bfceb7F4e9a1F0C3
 *         - PoolVault:  0x0Eb42804BF897662aF851370eaeAdcDBEC1b97ed
 */
interface I0xbowPrivacyPools {
    struct G1Point {
        uint256 x;
        uint256 y;
    }

    /// @notice Exact 0xbow Withdrawal struct (processooor spelled with three o's per privacy-pools-core).
    struct Withdrawal {
        address processooor;
        uint256 scope;
        bytes data; // abi.encode(address recipient, uint16 relayerFeeBps)
    }

    struct RingProof {
        G1Point keyImage;
        uint256 c0;
        uint256[] responses;
    }

    struct RagequitProof {
        G1Point rG;
        G1Point rH;
        uint256 s;
    }

    function updateRoot(bytes32 aspRoot, string calldata ipfsCID) external returns (uint256 index);
    function latestRoot() external view returns (bytes32);
    function latestIPFSCID() external view returns (string memory);
    function isApprovedAspRoot(bytes32 aspRoot) external view returns (bool);
}
