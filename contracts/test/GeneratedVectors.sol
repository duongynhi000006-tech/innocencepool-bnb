// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @notice Real TypeScript-generated 8-member BN254 LSAG Proof-of-Innocence + Ragequit DLEQ vectors.
/// Verified on-chain in Foundry via native EVM 0x06 (ecAdd) and 0x07 (ecMul) precompiles!
library GeneratedVectors {
    uint256 internal constant CHAIN_ID = 97;
    uint256 internal constant SCOPE = 5601;
    uint256 internal constant DENOMINATION_WEI = 0.1 ether;

    address internal constant EXPECTED_ENTRYPOINT = 0x5615dEB798BB3E4dFa0139dFa1b3D433Cc23b72f;
    address internal constant EXPECTED_POOL = 0x2e234DAe75C793f67A35089C9d99245E1C58470b;
    address internal constant PROCESSOOOR = 0x000000000000000000000000000000000000cafE;
    address internal constant RECIPIENT = 0x000000000000000000000000000000000000bEEF;
    address internal constant CLEAN_USER_DEPOSITOR = 0x0000000000000000000000000000000000001003;
    address internal constant EXCLUDED_DEPOSITOR = 0x000000000000000000000000000000000000dEaD;
    uint16 internal constant FEE_BPS = 50;

    uint256 internal constant H_IMAGE_X = 0x03f49fab1e7779d3bad413e8b769c4c211b9d3ef17dfa08c37a74af9b3eaaee6;
    uint256 internal constant H_IMAGE_Y = 0x0489b198a392e4bd60ddde57fc66e965023f378eaedb4d5b8e8a32c683e3c8fc;

    bytes32 internal constant ASP_ROOT = 0xba0458dc16e0677e23f7271ad72e0df3f3b393724ab58e9ed3395461d084a689;
    bytes32 internal constant WITHDRAWAL_CTX_HASH = 0x3fa1cfbf353d06d804a6104dfef8d34de3c864cb3f010735b22c8a277c498516;
    bytes32 internal constant USER_LABEL = 0xf19f98d72cc3fcb9e8fb209d7b325cc7d406794906184b0d64d3c35918f8aab0;
    bytes32 internal constant EXCLUDED_LABEL = 0x586238667ec2be32bec7565e169764c5f9d8dcaaf3f21e27fc661b3f57ca8f46;
    bytes32 internal constant USER_NULLIFIER_HASH = 0xd3f855dbb2180ba04e4b675b1b478b1246046458dbf2542723497fc53e7409b3;
    bytes32 internal constant EXCLUDED_NULLIFIER_HASH = 0x8d8946ae255330e1cb4722d17d5142442d0179572fc9c1b259910dcc6f39e57b;

    uint256 internal constant USER_KI_X = 0x161fcf423eb0eb625b860c4b9e23c0b8b6d74994f91c8889d5d2074b4c35391d;
    uint256 internal constant USER_KI_Y = 0x0d37d3dcf1af2ece673c101202b1c9fc78b781a70eec2bf5759b6ebcc974e443;
    uint256 internal constant LSAG_C0 = 0x2607ac44d00754e651692961aa4eb34c46914279b3f4626de87d2cb2e238d418;

    uint256 internal constant EXCLUDED_PK_X = 0x23a2c593cb37c5b490f4f22620cf73272c8b1931afdbefd8f29b830857022d68;
    uint256 internal constant EXCLUDED_PK_Y = 0x269bf4fd063ff942cfc18006a2335543fc0a516908f5957bd1dd9dff4d573598;
    uint256 internal constant EXCLUDED_KI_X = 0x18d61f05fea6dbcfacde5e2b8b8831ef08d43443255c2fe42a587808475d4ada;
    uint256 internal constant EXCLUDED_KI_Y = 0x0c859cde1619dff5fc091a2b99448b6d10b5b9e7d3a5edc75fa4ab8b7b765c35;
    uint256 internal constant EXCLUDED_RQ_RG_X = 0x02cfbc12559bd345479bfb0c6b18886b8c9f036d8555f2f12959ebd65ed89373;
    uint256 internal constant EXCLUDED_RQ_RG_Y = 0x2e03efed2689c1536101a072742ec10e2eb640fdda4554343127af9d76c6a1f3;
    uint256 internal constant EXCLUDED_RQ_RH_X = 0x06d78cb4fffd33646c8cb0c68798aacabd8c12e80978354c1e77419780facf50;
    uint256 internal constant EXCLUDED_RQ_RH_Y = 0x093a7ed66f1f98257aa41adf20b5a49dec6cd41ebe9029612cf0535a787f83ec;
    uint256 internal constant EXCLUDED_RQ_S = 0x1c9d854cab9aa13f156d4a4a16db21d98b5c6720795120f57e7fa15e3944e4f3;

    uint256 internal constant USER_RQ_RG_X = 0x057b7c96e9c6bf86a4223e9499e669526d6665673b0f7d67e3c1b07c02e3d082;
    uint256 internal constant USER_RQ_RG_Y = 0x104ddd7a8202a6211a4fbef076d8bf81e065b1067f459f9a88838f839435a090;
    uint256 internal constant USER_RQ_RH_X = 0x101783aeab00cd182d6e850bf036f0f2180b5470fdc442219712cdb1a4e926df;
    uint256 internal constant USER_RQ_RH_Y = 0x2332aba78db933d26b9f5007aca275ad48fdccf73c09b0dd088e41bc468718ed;
    uint256 internal constant USER_RQ_S = 0x07120bfc029846a3ba43496be56b9ca433ed688ee81d7444421eeaa0dbef08a3;

    function ringPubKeysX() internal pure returns (uint256[8] memory xs) {
        xs[0] = 0x2fee2297614277b641d4de1f78f8240d41fd94963c62ea0da0ac78e60932c581;
        xs[1] = 0x2abe126ff27feb2cf6c2b84928c3a2915313335a5534765127d85bac0d681f7a;
        xs[2] = 0x2c8427637dddcb2e330fc677135934ada0ce07691a4d703cb0f41fefb1a32c84;
        xs[3] = 0x205de9e20f0cceac1f81d4f774ac71c80a353cc9839cccd6b9f97159a9fb9a86;
        xs[4] = 0x0ba5bcb96aa6c78f0d0b786b788c0d9f438c748f334b001a7a4493cd605321ec;
        xs[5] = 0x16b6b1b533dc7a4004b55def0c1e074220382f0d1c21bd00ad1d4236e5c7e961;
        xs[6] = 0x2a495e59d42bdaaaa17f79dacefdb75da7b10e9ca0bcd520eedec36f409c4953;
        xs[7] = 0x2f732b96427194979106cb507084b04bd2d07ea0490554c90415fdc00e465efe;
    }

    function ringPubKeysY() internal pure returns (uint256[8] memory ys) {
        ys[0] = 0x0e8006ddd9be1094611f39af74870e90916b9a391971756f0ba26f7516acb6ae;
        ys[1] = 0x23b42626c0b04bc72e3614f98ffda8f78546b57888c3c8d82361922693349628;
        ys[2] = 0x283e92f18fa588e2cf3376b069e22f658533eedfdf12392e893f3a6f595594dc;
        ys[3] = 0x2b2d01f5572aa5d8df07f2d41ab412f72d48d772bd11f135b11038c0bdb032d9;
        ys[4] = 0x16a0efbf9fdde20c030add7d48fc6f072dcfa2f544b8fe1f0fd3fad5c55af3c2;
        ys[5] = 0x09134f34c0a2417764687a5a482d534fb24a5b96c8b6920a2bd7d0c13c8c555f;
        ys[6] = 0x21ee48e2162dac2c8ae81784344bcf02bfc78b52b908c6869a14660e54d29bc1;
        ys[7] = 0x031f9e16e9a948021eb0e62eb27bcd5408b6a8f94432bc9a3e06318906055fbb;
    }

    function lsagResponses() internal pure returns (uint256[] memory s) {
        s = new uint256[](8);
        s[0] = 0x0514eee65b800a68eeb84f5f283dbba747b3a41e5da8055098ec417763f35a22;
        s[1] = 0x14866f6eb0b25afe3dbeb4183a3fc9296eada4aba70e6ed3c730298e3ff94be1;
        s[2] = 0x2a72d95c3fc664e94b0c3d5a83e30ca1078c35a9b202413dfe5670a5aedac199;
        s[3] = 0x2effeeb794a84d3e46d2412b25b4adb36aead64d2fb2d505c240c750cb6e9353;
        s[4] = 0x05ed6fe107251cb937046ac68e87972ac4b24700b87e7afeec577f8a41f72d64;
        s[5] = 0x21250441354bbe6919a82645daa8a8a21a4eb1d222115929af527a8ef94a28c5;
        s[6] = 0x11fca5b82e7f2c2d7dc53f2e06e9b876dfba8df41dfdb1daefb8b26b5ee32d50;
        s[7] = 0x302f2c090a29e69a74a385b3ec6ca70aa75fe937347d853a7bbfa2b46f1061b8;
    }
}
