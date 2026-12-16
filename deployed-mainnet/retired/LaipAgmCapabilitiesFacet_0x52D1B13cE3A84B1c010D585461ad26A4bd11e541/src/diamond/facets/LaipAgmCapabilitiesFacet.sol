// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Modifiers} from "../Modifiers.sol";
import {LaipV3Keys, MAX_SESSION_DURATION, MIN_SESSION_DURATION} from "../libraries/LibAppStorage.sol";
import {LibERC20} from "../libraries/LibERC20.sol";
import {LibLemnicoin, HolderFalconSig} from "../libraries/LibLemnicoin.sol";
import {LibSlhEconomics} from "../libraries/LibSlhEconomics.sol";
import {LibLaipAgm, LaipAgmSig} from "../libraries/LibLaipAgm.sol";

error AgmCapVerifierUnset();
error AgmCapNotRegistered(address account);
error AgmCapNotSameSeed();
error AgmCapRecoveryFromSelf();
error AgmCapZeroRecipient();
error AgmCapZeroAmount();
error AgmCapInvalidCexAddress();
error AgmCapInvalidSessionDuration();
error AgmCapExpired();
error AgmCapBadNonce(uint256 expected, uint256 provided);
error AgmCapInsufficientGas(uint256 provided, uint256 required);

/// @title LaipAgmCapabilitiesFacet — recovery, CEX session and burn without the attestor
/// @notice ADDITIVE facet. The same three operations as LAIPV3CapabilitiesFacet, authorized by
///         holder Falcon + SLH-DSA + LAIP_AGM and no attestor signature. They exist only while a
///         LAIP_AGM verifier is wired; with none wired the V3 versions are the route.
contract LaipAgmCapabilitiesFacet is Modifiers {
    event LaipAgmRecovery(
        address indexed from, address indexed recoveredBy, address indexed to, uint256 amount, uint256 nonce, bool slhVerified
    );
    event LaipAgmCexSession(
        address indexed user, address indexed cexAddress, uint256 expiry, uint256 nonce, bool slhVerified
    );
    event LaipAgmBurn(address indexed from, uint256 amount, uint256 nonce, bool slhVerified);
    // Emitted with the same shape as the V3 facet so existing indexers keep working.
    event RecoveryTransferExecuted(
        address indexed from, address indexed recoveredBy, address indexed to, uint256 amount, uint256 nonce
    );
    event CexSessionCreated(address indexed user, address indexed cexAddress, uint256 expiry, uint256 nonce);

    uint256 internal constant AGM_ENTRY_GAS_FLOOR = 6_000_000;

    bytes32 private constant RECOVERY_TYPEHASH =
        keccak256("PQRecovery(address from,address recoveredBy,address to,uint256 amount,bytes32 quantumInputHash,uint256 nonce,uint256 deadline)");
    bytes32 private constant SESSION_TYPEHASH =
        keccak256("PQSession(address user,address cexAddress,uint256 duration,bytes32 quantumInputHash,uint256 nonce,uint256 deadline)");

    // ===================== MESSAGES =====================
    // Same m as the V3 facet, so the SLH-DSA signature is built the same way.

    function laipAgmRecoveryMessage(address from, address recoveredBy, address to, uint256 amount)
        public view returns (bytes32)
    {
        return keccak256(abi.encodePacked("LEMNICOIN_RECOVERY", block.chainid, from, recoveredBy, to, amount));
    }

    function laipAgmSessionMessage(address user, address cexAddress, uint256 duration)
        public view returns (bytes32)
    {
        return keccak256(abi.encodePacked("LEMNICOIN_SESSION", block.chainid, user, cexAddress, duration));
    }

    function laipAgmBurnMessage(address from, uint256 amount) public view returns (bytes32) {
        return keccak256(abi.encodePacked("LEMNICOIN_BURN", block.chainid, from, amount));
    }

    // The holder Falcon key signs the SAME EIP-712 structs as the V3 versions of these operations
    // (PQRecovery, PQSession, and PQAttestation with a zero recipient for burn), with the message
    // hash m as quantumInputHash. A wallet that can sign the V3 operation can sign this one.

    function laipAgmRecoveryDigests(
        address from, address recoveredBy, address to, uint256 amount, uint256 nonce, uint256 deadline
    ) public view returns (bytes32 falconDigest, bytes32 agmDigest) {
        bytes32 m = laipAgmRecoveryMessage(from, recoveredBy, to, amount);
        falconDigest = keccak256(abi.encodePacked("\x19\x01", LibLemnicoin.domainSeparatorV4(),
            keccak256(abi.encode(RECOVERY_TYPEHASH, from, recoveredBy, to, amount, m, nonce, deadline))));
        agmDigest = LibLaipAgm.spendDigest(m, nonce);
    }

    function laipAgmSessionDigests(
        address user, address cexAddress, uint256 duration, uint256 nonce, uint256 deadline
    ) public view returns (bytes32 falconDigest, bytes32 agmDigest) {
        bytes32 m = laipAgmSessionMessage(user, cexAddress, duration);
        falconDigest = keccak256(abi.encodePacked("\x19\x01", LibLemnicoin.domainSeparatorV4(),
            keccak256(abi.encode(SESSION_TYPEHASH, user, cexAddress, duration, m, nonce, deadline))));
        agmDigest = LibLaipAgm.spendDigest(m, nonce);
    }

    function laipAgmBurnDigests(address from, uint256 amount, uint256 nonce, uint256 deadline)
        public view returns (bytes32 falconDigest, bytes32 agmDigest)
    {
        bytes32 m = laipAgmBurnMessage(from, amount);
        falconDigest = LibLemnicoin.attestationDigest(from, address(0), amount, m, nonce, deadline);
        agmDigest = LibLaipAgm.spendDigest(m, nonce);
    }

    // ===================== INTERNALS =====================

    function _enter() internal view {
        if (!LibLaipAgm.enforced(s)) revert AgmCapVerifierUnset();
        if (gasleft() < AGM_ENTRY_GAS_FLOOR) revert AgmCapInsufficientGas(gasleft(), AGM_ENTRY_GAS_FLOOR);
    }

    function _requireV3(address account) internal view returns (LaipV3Keys storage k) {
        k = s.laipV3[account];
        if (!k.registered) revert AgmCapNotRegistered(account);
    }

    /// @dev Holder Falcon over the capability digest, then LAIP_AGM, both under `account`'s keys.
    ///      Burns the nonce. Returns the nonce the SLH-DSA signature binds.
    function _falconAndAgm(
        address account, bytes32 falconDigest, bytes32 agmDigest, uint256 nonce, uint256 deadline,
        HolderFalconSig calldata holderSig, LaipAgmSig calldata agmSig
    ) internal returns (uint256 n0) {
        if (block.timestamp > deadline) revert AgmCapExpired();
        LibLemnicoin.requireNotRingAccount(s, account);
        n0 = s.pqAttestationNonce[account];
        if (nonce != n0) revert AgmCapBadNonce(n0, nonce);
        LibLemnicoin.verifyHolderFalcon(s, account, falconDigest, holderSig);
        LibLaipAgm.requireValid(s, account, agmDigest, agmSig);
        s.pqAttestationNonce[account] = n0 + 1;
    }

    function _requireSameSeed(address from, address rescuer) internal view {
        LaipV3Keys storage a = s.laipV3[from];
        LaipV3Keys storage b = s.laipV3[rescuer];
        if (!b.registered) revert AgmCapNotRegistered(rescuer);
        if (a.curveHash != b.curveHash ||
            a.slhdsaPkHash != b.slhdsaPkHash ||
            a.mldsaPkHash != b.mldsaPkHash ||
            s.ownershipCommitmentV3[from] != s.ownershipCommitmentV3[rescuer]) {
            revert AgmCapNotSameSeed();
        }
    }

    // ===================== RECOVERY =====================

    /// @notice Move funds out of `from` (a wallet of the caller's own seed whose EVM key is
    ///         compromised). Signatures are made with the seed's keys, under `from`'s registrations.
    function recoveryTransferAgm(
        address from,
        address to,
        uint256 amount,
        uint256 nonce,
        uint256 deadline,
        bytes calldata slhPubKey,
        bytes calldata slhSig,
        HolderFalconSig calldata holderSig,
        LaipAgmSig calldata agmSig
    ) external payable whenNotPaused nonReentrant returns (bool) {
        _enter();
        if (amount == 0) revert AgmCapZeroAmount();
        if (to == address(0)) revert AgmCapZeroRecipient();
        if (from == msg.sender) revert AgmCapRecoveryFromSelf();
        LaipV3Keys storage fromKeys = _requireV3(from);
        _requireSameSeed(from, msg.sender);

        bytes32 m = laipAgmRecoveryMessage(from, msg.sender, to, amount);
        (bytes32 fd, bytes32 ad) = laipAgmRecoveryDigests(from, msg.sender, to, amount, nonce, deadline);
        uint256 n0 = _falconAndAgm(from, fd, ad, nonce, deadline, holderSig, agmSig);
        bool slhVerified = LibSlhEconomics.slhRequired(s, from, amount)
            ? LibSlhEconomics.strictSlh(s, fromKeys, m, n0, slhPubKey, slhSig)
            : LibSlhEconomics.bestEffortSlh(s, fromKeys, m, n0, slhPubKey, slhSig);
        if (!slhVerified) LibSlhEconomics.noteSlhFree(s, from, amount);

        LibERC20._transfer(from, to, amount);
        LibLemnicoin.collectProtocolFee(amount);
        emit RecoveryTransferExecuted(from, msg.sender, to, amount, nonce);
        emit LaipAgmRecovery(from, msg.sender, to, amount, nonce, slhVerified);
        return true;
    }

    // ===================== CEX SESSION =====================

    /// @notice Open a CEX session. The hash factor is always required when the chain is strict.
    function createCexSessionAgm(
        address cexAddress,
        uint256 duration,
        uint256 nonce,
        uint256 deadline,
        bytes calldata slhPubKey,
        bytes calldata slhSig,
        HolderFalconSig calldata holderSig,
        LaipAgmSig calldata agmSig
    ) external payable whenNotPaused nonReentrant returns (bool) {
        _enter();
        if (cexAddress == address(0)) revert AgmCapInvalidCexAddress();
        if (duration < MIN_SESSION_DURATION || duration > MAX_SESSION_DURATION) {
            revert AgmCapInvalidSessionDuration();
        }
        LaipV3Keys storage k = _requireV3(msg.sender);

        bytes32 m = laipAgmSessionMessage(msg.sender, cexAddress, duration);
        (bytes32 fd, bytes32 ad) = laipAgmSessionDigests(msg.sender, cexAddress, duration, nonce, deadline);
        uint256 n0 = _falconAndAgm(msg.sender, fd, ad, nonce, deadline, holderSig, agmSig);
        bool slhVerified = LibSlhEconomics.chainStrict(s)
            ? LibSlhEconomics.strictSlh(s, k, m, n0, slhPubKey, slhSig)
            : LibSlhEconomics.bestEffortSlh(s, k, m, n0, slhPubKey, slhSig);

        uint256 expiry = block.timestamp + duration;
        s.userCexSession[msg.sender][cexAddress] = expiry;
        emit CexSessionCreated(msg.sender, cexAddress, expiry, nonce);
        emit LaipAgmCexSession(msg.sender, cexAddress, expiry, nonce, slhVerified);
        return true;
    }

    // ===================== BURN =====================

    function quantumBurnAgm(
        uint256 amount,
        uint256 nonce,
        uint256 deadline,
        bytes calldata slhPubKey,
        bytes calldata slhSig,
        HolderFalconSig calldata holderSig,
        LaipAgmSig calldata agmSig
    ) external payable whenNotPaused nonReentrant returns (bool) {
        _enter();
        if (amount == 0) revert AgmCapZeroAmount();
        LaipV3Keys storage k = _requireV3(msg.sender);

        bytes32 m = laipAgmBurnMessage(msg.sender, amount);
        (bytes32 fd, bytes32 ad) = laipAgmBurnDigests(msg.sender, amount, nonce, deadline);
        uint256 n0 = _falconAndAgm(msg.sender, fd, ad, nonce, deadline, holderSig, agmSig);
        bool slhVerified = LibSlhEconomics.slhRequired(s, msg.sender, amount)
            ? LibSlhEconomics.strictSlh(s, k, m, n0, slhPubKey, slhSig)
            : LibSlhEconomics.bestEffortSlh(s, k, m, n0, slhPubKey, slhSig);
        if (!slhVerified) LibSlhEconomics.noteSlhFree(s, msg.sender, amount);

        LibERC20._burn(msg.sender, amount);
        LibLemnicoin.collectProtocolFee(amount);
        emit LaipAgmBurn(msg.sender, amount, nonce, slhVerified);
        return true;
    }
}
