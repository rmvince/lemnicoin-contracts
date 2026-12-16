// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {AppStorage} from "./LibAppStorage.sol";

/// @notice A LAIP_AGM signature: the hidden key (two field words) and the proof.
struct LaipAgmSig {
    uint256 key0;
    uint256 key1;
    bytes proof;
}

interface ILaipAgmVerifier {
    function verify(bytes32 digest, uint256 key0, uint256 key1, bytes calldata proof)
        external view returns (bool);
}

error LaipAgmNotRegistered(address account);
error LaipAgmKeyMismatch();
error LaipAgmVerificationFailed();
error LaipAgmPathRequired(address account);

/// @title LibLaipAgm — the LAIP_AGM factor, shared by every facet that checks it
/// @notice LAIP_AGM is an isogeny signature verified as a zk-STARK. The chain stores one word per
///         account, keccak256(key0, key1); a spend supplies key0 and key1 in calldata and the
///         verifier checks the proof against them.
library LibLaipAgm {
    /// @notice True when this chain checks LAIP_AGM (a verifier is wired).
    function enforced(AppStorage storage s) internal view returns (bool) {
        return s.laipAgmVerifier != address(0);
    }

    /// @notice True when `account` must use the LAIP_AGM entrypoints.
    function bound(AppStorage storage s, address account) internal view returns (bool) {
        return s.laipAgmVerifier != address(0) && s.laipAgmKeyHash[account] != bytes32(0);
    }

    /// @notice Closes an entrypoint that does not check LAIP_AGM to accounts that registered a
    ///         LAIP_AGM key, so the extra factor cannot be skipped by choosing an older path.
    ///         With no verifier wired the gate is open, so nobody is ever stranded.
    function requireNotAgmDowngrade(AppStorage storage s, address account) internal view {
        if (bound(s, account)) revert LaipAgmPathRequired(account);
    }

    /// @notice True when ring `account` must use the ring LAIP_AGM entrypoints: a verifier is wired
    ///         and at least one of its members has signed through them.
    function ringBound(AppStorage storage s, address account) internal view returns (bool) {
        return s.laipAgmVerifier != address(0) && s.ringAgmBoundCount[account] != 0;
    }

    /// @notice Closes a ring entrypoint that does not check LAIP_AGM to a ring that has started
    ///         using it. Open again whenever no verifier is wired.
    function requireNotRingAgmDowngrade(AppStorage storage s, address account) internal view {
        if (ringBound(s, account) || bound(s, account)) revert LaipAgmPathRequired(account);
    }

    function postedKey(address wallet, bytes32 digest) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(wallet, digest));
    }

    /// @notice As requireProof, with the signature's parts passed separately.
    function requireProofParts(
        AppStorage storage s, bytes32 digest, uint256 key0, uint256 key1, bytes calldata proof
    ) internal view {
        try ILaipAgmVerifier(s.laipAgmVerifier).verify(digest, key0, key1, proof) returns (bool ok) {
            if (!ok) revert LaipAgmVerificationFailed();
        } catch {
            revert LaipAgmVerificationFailed();
        }
    }

    function keyHash(uint256 key0, uint256 key1) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(key0, key1));
    }

    /// @notice The digest LAIP_AGM signs for a spend. `m` already binds chain, parties and amount;
    ///         the nonce makes the signature single-use and the contract address stops reuse on
    ///         another deployment.
    function spendDigest(bytes32 m, uint256 nonce) internal view returns (bytes32) {
        return keccak256(abi.encodePacked("LAIP_AGM_SPEND", address(this), m, nonce));
    }

    /// @notice Reverts unless `sig` is a valid LAIP_AGM signature over `digest` under the key
    ///         registered for `account`. Call only when enforced(s) is true.
    function requireValid(
        AppStorage storage s,
        address account,
        bytes32 digest,
        LaipAgmSig calldata sig
    ) internal view {
        bytes32 h = s.laipAgmKeyHash[account];
        if (h == bytes32(0)) revert LaipAgmNotRegistered(account);
        if (keyHash(sig.key0, sig.key1) != h) revert LaipAgmKeyMismatch();
        requireProof(s, digest, sig);
    }

    /// @notice Reverts unless the proof verifies against the key carried in `sig`.
    function requireProof(AppStorage storage s, bytes32 digest, LaipAgmSig calldata sig) internal view {
        try ILaipAgmVerifier(s.laipAgmVerifier).verify(digest, sig.key0, sig.key1, sig.proof) returns (bool ok) {
            if (!ok) revert LaipAgmVerificationFailed();
        } catch {
            revert LaipAgmVerificationFailed();
        }
    }
}
