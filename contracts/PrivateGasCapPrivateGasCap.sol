// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * PrivateGasCap (Zama FHEVM)
 *
 * Goal
 *  - Keep the per-tx gas cap SECRET (encrypted on-chain).
 *  - Let users privately pre-check whether their current tx has "enough" gas (encrypted verdict).
 *  - Actually REJECT execution unless the caller presents an off-chain Pass (EIP-712 signature)
 *    that is only issued when the encrypted precheck succeeded.
 *
 * Why this design?
 *  - On FHEVM you must avoid branching on encrypted booleans.
 *  - A strict on-chain revert from an encrypted comparison would require decryption, which the
 *    contract cannot do. So we split into:
 *       (1) private precheck → encrypted verdict (no leakage of the cap value);
 *       (2) guarded execution → requires an off-chain Pass issued only if (1) said "OK".
 *
 * Libraries:
 *  - Uses ONLY official Zama FHE Solidity library and SepoliaConfig.
 *  - No unsupported/deprecated packages.
 */

import {
    FHE,
    ebool,
    euint32,
    externalEuint32
} from "@fhevm/solidity/lib/FHE.sol";

import { SepoliaConfig } from "@fhevm/solidity/config/ZamaConfig.sol";

contract PrivateGasCapPrivateGasCap is SepoliaConfig {
    /* ─────────────────────────── Meta ─────────────────────────── */

    function version() external pure returns (string memory) {
        return "PrivateGasCap/1.0.0";
    }

    /* ─────────────────────────── Ownable ─────────────────────────── */

    address public owner;
    modifier onlyOwner() { require(msg.sender == owner, "Not owner"); _; }

    constructor() {
        owner = msg.sender;

        // Initialize with a safe default to avoid zero handle before first set.
        _maxGasLeftEnc = FHE.asEuint32(1_000_000); // arbitrary default
        FHE.allowThis(_maxGasLeftEnc);
    }

    function transferOwnership(address newOwner) external onlyOwner {
        require(newOwner != address(0), "Zero owner");
        owner = newOwner;
    }

    /* ───────────────────── Encrypted Gas Cap ───────────────────── */

    // Secret limit: maximum allowed gasleft() at the check point.
    // If caller's gasleft() is ABOVE the secret cap, the policy should reject.
    euint32 private _maxGasLeftEnc;

    /// Emitted whenever the secret cap is updated (we publish only the handle).
    event GasCapUpdated(bytes32 capHandle);

    /// Admin sets secret cap (encrypted). Inputs share the same proof from Relayer SDK.
    function setCapEncrypted(
        externalEuint32 capExt,
        bytes calldata proof
    ) external onlyOwner {
        euint32 cap = FHE.fromExternal(capExt, proof);
        _maxGasLeftEnc = cap;
        FHE.allowThis(_maxGasLeftEnc);

        emit GasCapUpdated(FHE.toBytes32(_maxGasLeftEnc));
    }

    /// Dev-only plain setter (DO NOT USE IN PRODUCTION).
    function setCapPlain(uint32 cap) external onlyOwner {
        _maxGasLeftEnc = FHE.asEuint32(cap);
        FHE.allowThis(_maxGasLeftEnc);
        emit GasCapUpdated(FHE.toBytes32(_maxGasLeftEnc));
    }

    /// Optional: expose the handle for audits/demos; does not reveal the value.
    function getCapHandle() external view returns (bytes32) {
        return FHE.toBytes32(_maxGasLeftEnc);
    }

    /// Optional: mark the cap ciphertext as publicly decryptable (demo/audit).
    function makeCapPublic() external onlyOwner {
        FHE.makePubliclyDecryptable(_maxGasLeftEnc);
    }

    /* ─────────────── Private Precheck (encrypted verdict) ─────────────── */

    /// Emitted to give the UI a handle for user-decrypt; verdict is ebool (1=allowed, 0=deny).
    event GasPrechecked(address indexed caller, bytes32 verdictHandle, uint256 snapshotGasLeft);

    /**
     * @notice Privately check if current tx's gasleft() is within the secret cap.
     * @dev    - Converts gasleft() to an encrypted constant; compares with encrypted cap.
     *         - Returns encrypted verdict and emits its handle.
     *         - Grants caller private decrypt rights (userDecrypt path).
     */
    function precheckGas() external returns (ebool allowed) {
        uint256 gl = gasleft();
        // allowed := (gasleft() <= cap)
        euint32 glCt = FHE.asEuint32(uint32(gl > type(uint32).max ? type(uint32).max : gl));
        ebool le     = FHE.le(glCt, _maxGasLeftEnc);

        // Decrypt rights & reuse rights
        FHE.allow(le, msg.sender);
        FHE.allowThis(le);

        emit GasPrechecked(msg.sender, FHE.toBytes32(le), gl);
        return le;
    }

    /* ────────────── Guarded Execution via EIP-712 Pass ────────────── */

    // We verify an owner's signature on a "Pass" that authorizes the caller to execute once
    // before deadline. Off-chain policy (service) issues the pass ONLY if precheckGas was OK.

    bytes32 private constant PASS_TYPEHASH = keccak256(
        "GasPass(address contractAddr,address caller,uint256 nonce,uint256 deadline)"
    );

    mapping(address => uint256) public nonces; // per-caller nonces to prevent replay

    /// Emitted when a guarded action is executed successfully.
    event GuardedExecuted(address indexed caller, uint256 nonce);

    /**
     * @notice Verify an owner-signed Pass and perform the guarded action.
     * @param deadline unix timestamp; tx must be included <= deadline
     * @param v,r,s    ECDSA signature from the current owner over the EIP-712 Pass
     *
     * Pass message (chain-agnostic EIP-712):
     *   GasPass {
     *     contractAddr: address(this),
     *     caller:       msg.sender,
     *     nonce:        nonces[msg.sender],
     *     deadline:     deadline
     *   }
     *
     * Off-chain flow:
     *  1) User calls precheckGas() and privately decrypts the verdict.
     *  2) If allowed, an off-chain service controlled by the owner issues this Pass (EIP-712 sig).
     *  3) User calls guardedExecute() providing the Pass. Contract verifies signature → executes.
     */
    function guardedExecute(uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
        require(block.timestamp <= deadline, "Pass expired");

        // Build EIP-712 digest: keccak256("\x19\x01" || domainSeparator || structHash)
        bytes32 domainSeparator = _domainSeparatorV4();
        bytes32 structHash = keccak256(abi.encode(
            PASS_TYPEHASH,
            address(this),
            msg.sender,
            nonces[msg.sender],
            deadline
        ));
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", domainSeparator, structHash));

        address signer = ecrecover(digest, v, r, s);
        require(signer == owner, "Invalid pass");

        // consume nonce
        unchecked { nonces[msg.sender]++; }

        // Here goes the protected effect. For demo we simply emit an event.
        emit GuardedExecuted(msg.sender, nonces[msg.sender]-1);
    }

    /* ──────────────── Minimal EIP-712 domain separator ──────────────── */

    // We compute a chain-bound domain separator compatible with Ethers v6 signTypedData flow.
    // typehash: EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)
    bytes32 private constant _EIP712DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant _NAME_HASH    = keccak256(bytes("PrivateGasCap"));
    bytes32 private constant _VERSION_HASH = keccak256(bytes("1"));

    function _domainSeparatorV4() internal view returns (bytes32) {
        return keccak256(abi.encode(
            _EIP712DOMAIN_TYPEHASH,
            _NAME_HASH,
            _VERSION_HASH,
            block.chainid,
            address(this)
        ));
    }
}
