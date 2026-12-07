// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Modifiers} from "../Modifiers.sol";
import {LaipV3Keys} from "../libraries/LibAppStorage.sol";
import {LibERC20} from "../libraries/LibERC20.sol";
import {LibLemnicoin, HolderFalconSig} from "../libraries/LibLemnicoin.sol";
import {LibRing} from "../libraries/LibRing.sol";
import {LibSlhEconomics} from "../libraries/LibSlhEconomics.sol";
import {LibLaipAgm, LaipAgmSig, LaipAgmNotRegistered, LaipAgmKeyMismatch} from "../libraries/LibLaipAgm.sol";
import {SlhDsaVerifier} from "../../crypto/SlhDsaVerifier.sol";

error RingAgmVerifierUnset();
error RingAgmNotARingAccount();
error RingAgmAmountZero();
error RingAgmZeroCounterparty();
error RingAgmExpired();
error RingAgmBadNonce(uint256 expected, uint256 provided);
error RingAgmFactorCountMismatch();
error RingAgmTooManySigners(uint256 provided, uint256 max);
error RingAgmMemberWalletMismatch(address wallet);
error RingAgmSignatureNotPosted(address wallet);
error RingAgmSlhNotRegistered(address wallet);
error RingAgmSlhKeyMismatch(address wallet);
error RingAgmSlhVerificationFailed(address wallet);
error RingAgmApprovalExceedsBalance(uint256 amount, uint256 balance);
error RingAgmInsufficientGas(uint256 provided, uint256 required);

/// @title RingAgmFacet — Multi-Sig ring transfers and approvals with LAIP_AGM, and no attestor
/// @notice A ring member is a wallet with its own keys. Here every member who signs the quorum
///         signs with all three of their own keys: holder Falcon (the quorum), SLH-DSA under the
///         ring's existing rule, and LAIP_AGM. The attestor takes no part.
///
///         BINDING. A ring stores only its members' Falcon key commitments. The first time a
///         member signs through this facet, the wallet named for them is recorded
///         (ringAgmMemberWallet) after checking that the wallet registered exactly that Falcon
///         key. From then on only that wallet's LAIP_AGM and SLH-DSA registrations are accepted
///         for that member. Once any member is bound, the ring's older entrypoints are closed
///         while a verifier is wired (LibLaipAgm.requireNotRingAgmDowngrade).
///
///         LARGE QUORUMS. A LAIP_AGM signature is about 46 KB, so three or more do not fit in one
///         transaction on most networks. A member's signature can be verified ahead of time with
///         postRingAgmSignature; the spend then carries an empty proof for that member.
///
///         NO LOCKOUT. With no verifier wired these functions revert and the older ring
///         entrypoints are open again.
contract RingAgmFacet is Modifiers {

    bytes32 internal constant LOS_COMMITMENT =
        0x5011820df0d8c8de5cee136edec7512fdb2ae279a33e7b25a52192e7931e04bb;

    uint256 public constant MAX_SIGNERS = 3;

    /// @notice One signing member's other two factors, in the same order as `memberSigs`.
    struct RingMemberFactors {
        /// @notice The member's wallet: its registrations hold the SLH-DSA and LAIP_AGM key hashes.
        address wallet;
        /// @notice SLH-DSA public key and signature. Empty when the ring's rule does not require it.
        bytes slhPubKey;
        bytes slhSig;
        /// @notice The LAIP_AGM key. `proof` empty means the signature was posted earlier.
        uint256 key0;
        uint256 key1;
        bytes proof;
    }

    event RingAgmMemberBound(address indexed account, bytes32 indexed memberCommitment, address wallet);
    event RingAgmSignaturePosted(address indexed wallet, bytes32 indexed digest);
    event RingAgmTransfer(address indexed from, address indexed to, uint256 amount, uint256 nonce, bool slhVerified);
    event RingAgmApproval(address indexed owner, address indexed spender, uint256 amount, uint256 nonce, bool slhVerified);

    // ===================== VIEWS =====================

    function ringAgmBound(address account) external view returns (bool) {
        return LibLaipAgm.ringBound(s, account);
    }

    function ringAgmMemberWallet(address account, bytes32 memberCommitment) external view returns (address) {
        return s.ringAgmMemberWallet[account][memberCommitment];
    }

    function ringAgmPosted(address wallet, bytes32 digest) external view returns (bool) {
        return s.ringAgmPosted[LibLaipAgm.postedKey(wallet, digest)];
    }

    /// @notice The message hash and the digest each member's LAIP_AGM key signs for a transfer.
    function ringAgmTransferDigest(address from, address to, uint256 amount, uint256 nonce)
        external view returns (bytes32 m, bytes32 agmDigest)
    {
        m = _transferHash(from, to, amount);
        agmDigest = LibLaipAgm.spendDigest(m, nonce);
    }

    function ringAgmApproveDigest(address owner_, address spender, uint256 amount, uint256 nonce)
        external view returns (bytes32 m, bytes32 agmDigest)
    {
        m = _approveHash(owner_, spender, amount);
        agmDigest = LibLaipAgm.spendDigest(m, nonce);
    }

    /// @notice Whether the SLH-DSA factor is required from each signing member for an operation of
    ///         this size. The same rule as RingV3TransferFacet.ringV3SlhRequired.
    function ringAgmSlhRequired(address account, uint256 amount) public view returns (bool) {
        if (!_slhStrict(account)) return false;
        uint256 marginalGas = s.ringConfig[account].threshold * LibSlhEconomics.SLH_MARGINAL_GAS;
        return !LibSlhEconomics.economicallyExemptForGas(s, account, amount, marginalGas);
    }

    /// @notice As ringAgmSlhRequired with the basefee supplied (nodes run eth_call with basefee 0).
    function ringAgmSlhRequiredAt(address account, uint256 amount, uint256 basefeeWei) external view returns (bool) {
        if (!_slhStrict(account)) return false;
        uint256 marginalGas = s.ringConfig[account].threshold * LibSlhEconomics.SLH_MARGINAL_GAS;
        return !LibSlhEconomics.economicallyExemptForGasAt(s, account, amount, marginalGas, basefeeWei);
    }

    /// @notice Gas that must remain at entry for `signers` members, `inlineProofs` of whom carry
    ///         their LAIP_AGM proof in the transaction.
    function ringAgmEntryGasFloor(uint256 signers, uint256 inlineProofs, bool slhRequired) public pure returns (uint256) {
        return 2_000_000 + signers * (2_000_000 + (slhRequired ? 1_400_000 : 0)) + inlineProofs * 1_700_000;
    }

    // ===================== POSTING =====================

    /// @notice Verify a wallet's LAIP_AGM signature over `digest` now, so a later ring operation
    ///         can refer to it instead of carrying the proof. Anyone may submit it: the proof is
    ///         checked against the key the wallet registered.
    function postRingAgmSignature(address wallet, bytes32 digest, LaipAgmSig calldata sig) external whenNotPaused {
        if (!LibLaipAgm.enforced(s)) revert RingAgmVerifierUnset();
        LibLaipAgm.requireValid(s, wallet, digest, sig);
        s.ringAgmPosted[LibLaipAgm.postedKey(wallet, digest)] = true;
        emit RingAgmSignaturePosted(wallet, digest);
    }

    // ===================== TRANSFER / APPROVE =====================

    function quantumTransferRingAgm(
        address from,
        address to,
        uint256 amount,
        bytes32 quantumInputHash,
        uint256 nonce,
        uint256 deadline,
        HolderFalconSig[] calldata memberSigs,
        RingMemberFactors[] calldata factors
    ) external payable whenNotPaused nonReentrant returns (bool) {
        uint256 gEntry = gasleft();
        if (amount == 0) revert RingAgmAmountZero();
        if (to == address(0)) revert RingAgmZeroCounterparty();

        LibLemnicoin.collectProtocolFee(amount);
        bool slhVerified = _authorize(
            gEntry, from, amount,
            LibLemnicoin.attestationDigest(from, to, amount, quantumInputHash, nonce, deadline),
            _transferHash(from, to, amount), nonce, deadline, memberSigs, factors
        );
        if (!slhVerified) LibSlhEconomics.noteSlhFree(s, from, amount);

        LibERC20._transfer(from, to, amount);
        emit RingAgmTransfer(from, to, amount, nonce, slhVerified);
        return true;
    }

    function quantumApproveRingAgm(
        address owner_,
        address spender,
        uint256 amount,
        bytes32 quantumInputHash,
        uint256 nonce,
        uint256 deadline,
        HolderFalconSig[] calldata memberSigs,
        RingMemberFactors[] calldata factors
    ) external payable whenNotPaused nonReentrant returns (bool) {
        uint256 gEntry = gasleft();
        if (spender == address(0)) revert RingAgmZeroCounterparty();
        if (amount > 0 && amount > s.balances[owner_]) {
            revert RingAgmApprovalExceedsBalance(amount, s.balances[owner_]);
        }

        LibLemnicoin.collectProtocolFee(amount);
        bool slhVerified = _authorize(
            gEntry, owner_, amount,
            LibLemnicoin.approvalDigest(owner_, spender, amount, quantumInputHash, nonce, deadline),
            _approveHash(owner_, spender, amount), nonce, deadline, memberSigs, factors
        );
        if (!slhVerified) LibSlhEconomics.noteSlhFree(s, owner_, amount);

        LibERC20._approve(owner_, spender, amount);
        s.quantumApprovedSpender[owner_][spender] = (amount > 0);
        emit RingAgmApproval(owner_, spender, amount, nonce, slhVerified);
        return true;
    }

    // ===================== INTERNALS =====================

    function _slhStrict(address account) internal view returns (bool) {
        if (s.slhDsaVerifier == address(0)) return false;
        if (s.laipV3RelaxSlh) return false;
        return s.ringConfig[account].threshold != 0;
    }

    function _transferHash(address from, address to, uint256 amount) internal view returns (bytes32) {
        return keccak256(abi.encodePacked("LEMNICOIN_TRANSFER", block.chainid, from, to, amount));
    }

    function _approveHash(address owner_, address spender, uint256 amount) internal view returns (bytes32) {
        return keccak256(abi.encodePacked("LEMNICOIN_APPROVE", block.chainid, owner_, spender, amount));
    }

    /// @dev Window, nonce, Falcon quorum, then per signing member: wallet binding, LAIP_AGM, and
    ///      SLH-DSA when required. Burns the nonce. Returns whether SLH-DSA was verified.
    function _authorize(
        uint256 gEntry,
        address account,
        uint256 amount,
        bytes32 falconDigest,
        bytes32 m,
        uint256 nonce,
        uint256 deadline,
        HolderFalconSig[] calldata memberSigs,
        RingMemberFactors[] calldata factors
    ) internal returns (bool slhRequired) {
        if (!LibLaipAgm.enforced(s)) revert RingAgmVerifierUnset();
        if (!s.ringConfig[account].registered) revert RingAgmNotARingAccount();
        if (factors.length != memberSigs.length) revert RingAgmFactorCountMismatch();
        // Send exactly the quorum: more signers only cost gas (three verifications each).
        if (memberSigs.length > MAX_SIGNERS) revert RingAgmTooManySigners(memberSigs.length, MAX_SIGNERS);

        slhRequired = ringAgmSlhRequired(account, amount);
        {
            uint256 inline_;
            for (uint256 i = 0; i < factors.length; i++) if (factors[i].proof.length != 0) inline_++;
            uint256 floor = ringAgmEntryGasFloor(factors.length, inline_, slhRequired);
            if (gEntry < floor) revert RingAgmInsufficientGas(gEntry, floor);
        }

        if (block.timestamp > deadline) revert RingAgmExpired();
        uint256 n0 = s.pqAttestationNonce[account];
        if (nonce != n0) revert RingAgmBadNonce(n0, nonce);

        // >= threshold valid Falcon signatures under distinct member keys of this ring.
        LibRing.verifyRingQuorum(s, account, falconDigest, memberSigs);

        bytes32 agmDigest = LibLaipAgm.spendDigest(m, n0);
        for (uint256 i = 0; i < factors.length; i++) {
            _checkMember(account, keccak256(abi.encodePacked(memberSigs[i].ntth)), factors[i], agmDigest, m, n0, slhRequired);
        }

        s.pqAttestationNonce[account] = n0 + 1;
    }

    function _checkMember(
        address account,
        bytes32 commitment,
        RingMemberFactors calldata f,
        bytes32 agmDigest,
        bytes32 m,
        uint256 n0,
        bool slhRequired
    ) internal {
        address wallet = f.wallet;
        address boundWallet = s.ringAgmMemberWallet[account][commitment];
        if (boundWallet == address(0)) {
            // First use by this member: the wallet must have registered exactly the Falcon key
            // that just signed the quorum. Recorded once; never changes.
            if (wallet == address(0) || s.holderFalconCommitment[wallet] != commitment) {
                revert RingAgmMemberWalletMismatch(wallet);
            }
            s.ringAgmMemberWallet[account][commitment] = wallet;
            s.ringAgmBoundCount[account] += 1;
            emit RingAgmMemberBound(account, commitment, wallet);
        } else if (boundWallet != wallet) {
            revert RingAgmMemberWalletMismatch(wallet);
        }

        // LAIP_AGM under the wallet's own registered key.
        bytes32 h = s.laipAgmKeyHash[wallet];
        if (h == bytes32(0)) revert LaipAgmNotRegistered(wallet);
        if (f.proof.length == 0) {
            if (!s.ringAgmPosted[LibLaipAgm.postedKey(wallet, agmDigest)]) revert RingAgmSignatureNotPosted(wallet);
        } else {
            if (LibLaipAgm.keyHash(f.key0, f.key1) != h) revert LaipAgmKeyMismatch();
            LibLaipAgm.requireProofParts(s, agmDigest, f.key0, f.key1, f.proof);
        }

        // SLH-DSA under the wallet's own LAIP-V3 registration, when the ring's rule requires it.
        if (slhRequired) {
            LaipV3Keys storage k = s.laipV3[wallet];
            if (!k.registered) revert RingAgmSlhNotRegistered(wallet);
            if (keccak256(f.slhPubKey) != k.slhdsaPkHash) revert RingAgmSlhKeyMismatch(wallet);
            bytes memory mu = abi.encodePacked(
                keccak256(abi.encodePacked(m, k.curveHash, bytes32(n0), LOS_COMMITMENT)));
            if (!SlhDsaVerifier(s.slhDsaVerifier).verify(f.slhPubKey, mu, f.slhSig)) {
                revert RingAgmSlhVerificationFailed(wallet);
            }
        }
    }
}
