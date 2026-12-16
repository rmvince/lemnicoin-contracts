// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Modifiers} from "../Modifiers.sol";
import {AppStorage, LaipV3Keys} from "../libraries/LibAppStorage.sol";
import {LibERC20} from "../libraries/LibERC20.sol";
import {LibLemnicoin, HolderFalconSig} from "../libraries/LibLemnicoin.sol";
import {LibSlhEconomics} from "../libraries/LibSlhEconomics.sol";
import {LibLaipAgm, LaipAgmSig, LaipAgmNotRegistered, LaipAgmKeyMismatch} from "../libraries/LibLaipAgm.sol";

error LaipAgmZeroHash();
error LaipAgmAlreadyRegistered();
error LaipAgmV3Required();
error LaipAgmVerifierUnset();
error LaipAgmVerifierNotContract();
error LaipAgmAmountZero();
error LaipAgmApprovalExceedsBalance(uint256 amount, uint256 balance);
error LaipAgmInsufficientGas(uint256 provided, uint256 required);

/// @title LaipAgmFacet — LAIP_AGM registration and the attestor-free transfer and approve
/// @notice ADDITIVE facet. A spend here needs three signatures made from the holder's seed and
///         checked on chain: holder Falcon (lattice), SLH-DSA (hash) and LAIP_AGM (isogeny,
///         verified as a zk-STARK, public key never revealed). No attestor signature and no
///         liveness gate.
///
///         NO-LOCKOUT RULES
///         1. Registration needs a valid LAIP_AGM proof, so a key that cannot sign cannot be
///            registered.
///         2. With no verifier wired (owner sets address zero) LAIP_AGM is not enforced: these
///            entrypoints then behave exactly like the existing holder-only V3 paths, including
///            their liveness gate, and the older paths reopen for every account.
///         3. Writes only its own storage (laipAgmKeyHash, laipAgmVerifier).
contract LaipAgmFacet is Modifiers {
    event LaipAgmVerifierSet(address verifier);
    event LaipAgmRegistered(address indexed account, bytes32 keyHash);
    event LaipAgmTransfer(
        address indexed from, address indexed to, uint256 amount, bytes32 m, bool slhVerified, bool agmVerified
    );
    event LaipAgmApproval(
        address indexed owner, address indexed spender, uint256 amount, uint256 nonce, bool slhVerified, bool agmVerified
    );

    /// @dev Under-provisioned calls fail here, early, and not at the end of a multi-million-gas
    ///      run. Same purpose as ENTRY_GAS_FLOOR in LAIPV3TransferFacet; sized for holder Falcon +
    ///      SLH-DSA + LAIP_AGM (about 4.6M) plus headroom.
    uint256 internal constant AGM_ENTRY_GAS_FLOOR = 6_000_000;

    // ===================== ADMIN =====================

    /// @notice Wire (or, with address zero, unwire) the LAIP_AGM verifier. Unwiring is the
    ///         no-lockout lever: it drops every account back to the existing V3 rules.
    function setLaipAgmVerifier(address verifier) external onlyOwner {
        if (verifier != address(0) && verifier.code.length == 0) revert LaipAgmVerifierNotContract();
        s.laipAgmVerifier = verifier;
        emit LaipAgmVerifierSet(verifier);
    }

    // ===================== REGISTRATION =====================

    /// @notice The digest both the holder Falcon key and the LAIP_AGM key sign to register.
    function laipAgmRegisterDigest(address account, bytes32 keyHash) public view returns (bytes32) {
        return keccak256(abi.encodePacked("LAIP_AGM_REGISTER", block.chainid, address(this), account, keyHash));
    }

    /// @notice Register the caller's LAIP_AGM key. Write-once; repeating the same key is a no-op.
    /// @dev Authorized by the holder Falcon key (a stolen EVM key alone cannot register), and the
    ///      LAIP_AGM proof over the same digest shows the caller can sign with the key.
    function registerLaipAgmKey(LaipAgmSig calldata agmSig, HolderFalconSig calldata holderSig) external {
        if (!LibLaipAgm.enforced(s)) revert LaipAgmVerifierUnset();
        if (!s.laipV3[msg.sender].registered) revert LaipAgmV3Required();
        // A ring account MAY record a LAIP_AGM key. Recording one grants no spending power on its
        // own: every single-holder entrypoint is already closed to a ring account inside the
        // Falcon layer (LibLemnicoin.transferWithHolderFalconAttestationFrom and its approve
        // counterpart both call requireNotRingAccount), so one member's seed cannot move a ring's
        // funds whether or not this key exists. Refusing it here only created a deadlock: a ring
        // whose member wallet is the ring account itself needs this key for RingAgmFacet, which
        // demands one from every signing member, and could never obtain it.

        bytes32 h = LibLaipAgm.keyHash(agmSig.key0, agmSig.key1);
        if (h == bytes32(0)) revert LaipAgmZeroHash();
        bytes32 current = s.laipAgmKeyHash[msg.sender];
        if (current != bytes32(0)) {
            if (current != h) revert LaipAgmAlreadyRegistered();
            return;
        }

        bytes32 digest = laipAgmRegisterDigest(msg.sender, h);
        LibLemnicoin.verifyHolderFalcon(s, msg.sender, digest, holderSig);
        LibLaipAgm.requireProof(s, digest, agmSig);

        s.laipAgmKeyHash[msg.sender] = h;
        emit LaipAgmRegistered(msg.sender, h);
    }

    // ===================== VIEWS =====================

    function laipAgmVerifier() external view returns (address) {
        return s.laipAgmVerifier;
    }

    function laipAgmKeyHash(address account) external view returns (bytes32) {
        return s.laipAgmKeyHash[account];
    }

    /// @notice True when this chain checks LAIP_AGM.
    function laipAgmEnforced() external view returns (bool) {
        return LibLaipAgm.enforced(s);
    }

    /// @notice True when `account` must use the LAIP_AGM entrypoints.
    function laipAgmBound(address account) external view returns (bool) {
        return LibLaipAgm.bound(s, account);
    }

    /// @notice The digest the LAIP_AGM key signs for a transfer with this nonce.
    function laipAgmTransferDigest(address from, address to, uint256 amount, uint256 nonce)
        external view returns (bytes32)
    {
        return LibLaipAgm.spendDigest(_transferHash(from, to, amount), nonce);
    }

    /// @notice The digest the LAIP_AGM key signs for an approval with this nonce.
    function laipAgmApproveDigest(address owner, address spender, uint256 amount, uint256 nonce)
        external view returns (bytes32)
    {
        return LibLaipAgm.spendDigest(_approveHash(owner, spender, amount), nonce);
    }

    function laipAgmEntryGasFloor() external pure returns (uint256) {
        return AGM_ENTRY_GAS_FLOOR;
    }

    // ===================== INTERNALS =====================

    /// @dev Same m as LAIPV3TransferFacet, so the SLH-DSA signature is built the same way.
    function _transferHash(address from, address to, uint256 amount) internal view returns (bytes32) {
        return keccak256(abi.encodePacked("LEMNICOIN_TRANSFER", block.chainid, from, to, amount));
    }

    function _approveHash(address owner, address spender, uint256 amount) internal view returns (bytes32) {
        return keccak256(abi.encodePacked("LEMNICOIN_APPROVE", block.chainid, owner, spender, amount));
    }

    function _requireGas(bool agm) internal view {
        if (agm && gasleft() < AGM_ENTRY_GAS_FLOOR) revert LaipAgmInsufficientGas(gasleft(), AGM_ENTRY_GAS_FLOOR);
    }

    function _slh(
        LaipV3Keys storage k, bytes32 m, uint256 nonce, uint256 amount,
        bytes calldata slhPubKey, bytes calldata slhSig
    ) internal returns (bool slhVerified) {
        slhVerified = LibSlhEconomics.slhRequired(s, msg.sender, amount)
            ? LibSlhEconomics.strictSlh(s, k, m, nonce, slhPubKey, slhSig) // true, or reverts
            : LibSlhEconomics.bestEffortSlh(s, k, m, nonce, slhPubKey, slhSig);
        if (!slhVerified) LibSlhEconomics.noteSlhFree(s, msg.sender, amount);
    }

    // ===================== TRANSFER =====================

    /// @notice Transfer authorized by holder Falcon + SLH-DSA + LAIP_AGM. No attestor.
    /// @param slhPubKey,slhSig  same rules as quantumTransferV3 (signature over mu_trustless).
    /// @param holderSig         holder Falcon signature over the attestation digest of this transfer.
    /// @param agmSig            LAIP_AGM signature over laipAgmTransferDigest(from, to, amount, nonce).
    function quantumTransferAgm(
        address to,
        uint256 amount,
        uint256 nonce,
        uint256 deadline,
        bytes calldata slhPubKey,
        bytes calldata slhSig,
        HolderFalconSig calldata holderSig,
        LaipAgmSig calldata agmSig
    ) external payable whenNotPaused nonReentrant returns (bool) {
        bool agm = LibLaipAgm.enforced(s);
        _requireGas(agm);
        if (amount == 0) revert LaipAgmAmountZero();
        // Not enforced on this chain: fall back to the existing holder-only rule, gate included.
        if (!agm) LibLemnicoin.requireHolderOnlyPathOpen(s);
        LaipV3Keys storage k = s.laipV3[msg.sender];
        if (!k.registered) revert LaipAgmV3Required();

        bytes32 m = _transferHash(msg.sender, to, amount);
        uint256 n0 = s.pqAttestationNonce[msg.sender]; // before the Falcon layer increments it

        // Lattice factor. Checks nonce and deadline, burns the nonce, reverts if invalid.
        LibLemnicoin.transferWithHolderFalconAttestationFrom(
            msg.sender, to, amount, m, nonce, deadline, holderSig.salt40, holderSig.s2_32, holderSig.ntth
        );
        // Hash factor, under the same strict / best-effort rule as the V3 paths.
        bool slhVerified = _slh(k, m, n0, amount, slhPubKey, slhSig);
        // Isogeny factor. Always required when enforced.
        if (agm) LibLaipAgm.requireValid(s, msg.sender, LibLaipAgm.spendDigest(m, n0), agmSig);

        LibERC20._transfer(msg.sender, to, amount);
        LibLemnicoin.collectProtocolFee(amount);
        emit LaipAgmTransfer(msg.sender, to, amount, m, slhVerified, agm);
        return true;
    }

    // ===================== APPROVE =====================

    /// @notice Approval authorized by holder Falcon + SLH-DSA + LAIP_AGM. No attestor.
    function quantumApproveAgm(
        address spender,
        uint256 amount,
        uint256 nonce,
        uint256 deadline,
        bytes calldata slhPubKey,
        bytes calldata slhSig,
        HolderFalconSig calldata holderSig,
        LaipAgmSig calldata agmSig
    ) external payable whenNotPaused nonReentrant returns (bool) {
        bool agm = LibLaipAgm.enforced(s);
        _requireGas(agm);
        if (!agm) LibLemnicoin.requireHolderOnlyPathOpen(s);
        LaipV3Keys storage k = s.laipV3[msg.sender];
        if (!k.registered) revert LaipAgmV3Required();
        if (amount > 0 && amount > s.balances[msg.sender]) {
            revert LaipAgmApprovalExceedsBalance(amount, s.balances[msg.sender]);
        }

        bytes32 mA = _approveHash(msg.sender, spender, amount);
        uint256 n0 = s.pqAttestationNonce[msg.sender];

        LibLemnicoin.approveWithHolderFalconInternal(msg.sender, spender, amount, mA, nonce, deadline, holderSig);
        bool slhVerified = _slh(k, mA, n0, amount, slhPubKey, slhSig);
        if (agm) LibLaipAgm.requireValid(s, msg.sender, LibLaipAgm.spendDigest(mA, n0), agmSig);

        LibERC20._approve(msg.sender, spender, amount);
        s.quantumApprovedSpender[msg.sender][spender] = (amount > 0);
        LibLemnicoin.collectProtocolFee(amount);
        emit LaipAgmApproval(msg.sender, spender, amount, nonce, slhVerified, agm);
        return true;
    }
}
