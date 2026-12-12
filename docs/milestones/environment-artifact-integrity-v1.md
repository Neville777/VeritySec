# Milestone: Environment Artifact Integrity v1

This milestone establishes cryptographically verified integrity for environment artifacts, ensuring that collected evidence cannot be tampered with or downgraded to unauthenticated formats.

## 1. Security Properties

| Property | Implementation Detail |
|---|---|
| **Range-read integrity** | AES-CTR with whole-file HMAC-SHA256 verification before releasing plaintext. |
| **Downgrade resistance** | Artifact metadata strictly enforces the recorded storage format (encryption vs plaintext). |
| **Sealed-chunk integrity** | Recovery rejects tampered sealed chunks; invalid tags terminate the trust chain. |
| **Finalized integrity** | Finalized artifacts (objects) mandate a valid authenticated trailer. |
| **Key separation** | HKDF-SHA256 derives independent encryption and MAC subkeys from the master key. |

## 2. Adversarial Test Matrix

The following failure scenarios are verified in `internal/artifactstream/crypto_test.go`:

### A. Range-Read & Authentication
- **TestRangeReadRejectsTamperedBytesInsideRequestedRange**: Modifying ciphertext inside the requested range causes read failure.
- **TestRangeReadAuthenticatesBeforeReleasingPlaintext**: Modifying ciphertext outside the requested range (but in the same file) causes rejection before any plaintext is released.
- **TestEncryptionDetectsTrailerTampering**: Modifying the HMAC trailer results in authentication failure.
- **TestNonceTamperIsRejected**: Tampering with the IV in the header is detected.
- **TestTamperedHeaderIsRejected**: Modifying header metadata (flags, key ID length) causes rejection.
- **TestTruncatedFinalizedObjectIsRejected**: Removing the tail of an encrypted object is detected.

### B. Downgrade Resistance
- **TestEncryptedArtifactRejectsPlaintextDowngrade**: Replacing an encrypted object with plaintext bytes is rejected.
- **TestEncryptedArtifactRejectsMissingTrailerDowngrade**: Removing both the seal flag and the trailer is rejected for artifacts recorded as encrypted.
- **TestClearedSealedFlagIsNotDowngraded**: Clearing the seal flag in the header while the trailer is present does not permit an unauthenticated read.
- **TestLegacyPlaintextArtifactStillOpens**: Legacy unencrypted artifacts remain readable when no encryption is recorded.

### C. Crash Recovery
- **TestRecoveryAdoptsVerifiedTaggedChunkWithoutRow**: A MAC-valid chunk file found on disk is adopted even if the database row write was lost.
- **TestRecoveryQuarantinesTamperedTaggedChunkWithoutRow**: A tampered chunk file without a database row is ignored, keeping only the verified prefix.
- **TestRecoveryFallsBackWhenSealedFlagHasNoTrailer**: An interrupted trailer write (seal flag set but magic missing) is recovered as an untagged trailing chunk.
- **TestSealedChunkTamperingIsNotDowngradedDuringRecovery**: A chunk that was successfully sealed but later corrupted fails recovery.

## 3. Architectural Invariant

A critical security boundary is enforced in the processing pipeline:

**No artifact-derived observation may be created from content that has not passed its required integrity verification.**

This ensures that corrupted or tampered evidence never enters the Knowledge system. Verified in `TestProcessingTamperedEncryptedArtifactYieldsNoObservations`.

## 4. Implementation Details

- **HKDF Derivation**: Independent keys for encryption (`veritysec artifact content key v1`) and authentication (`veritysec artifact mac key v1`).
- **Trailer Format**: `VSA1END!` magic followed by 32-byte HMAC-SHA256 tag.
- **Malleability Protection**: CTR is combined with Encrypt-then-MAC to prevent ciphertext manipulation.
- **TOCTOU Protection**: `internal/handler/environment_artifacts.go` forces a single-byte read at offset 0 (triggering `verify()`) before writing any HTTP response headers or bytes.

## Identity binding, digest check and immutability (format v2)

### Findings addressed

- A. A sealed file from artifact A copied over artifact B's path verified, because the MAC covered only header and ciphertext and subkeys were shared.
- B. Finalized objects stayed writable and nothing detected in-place edits after verification.
- The stored SHA-256 (digest of the plaintext, not of the stored bytes) was compared only by the processing loop and the explicit verify endpoint, never when content was downloaded.

### On-disk format

Header: `VSA1 | flags | keyIDLen | keyID | iv(16)`. Flags: bit0 sealed, bit1 derived subkeys, bit2 identity-bound (v2). Unknown flag bits are rejected. Trailer unchanged: `VSA1END!` + HMAC-SHA256.

- Legacy (v1, flags `derived|sealed`): subkeys = HKDF(master, nil salt, fixed info), MAC = HMAC(header || ciphertext). Still read as before.
- v2 (flags `derived|bound|sealed`):
  - Subkeys: HKDF-SHA256(master, salt = lp("veritysec artifact salt v2", scope, environmentID, artifactID), info "veritysec artifact content/mac key v2").
  - MAC = HMAC(header || ciphertext || AD || len(AD)), AD = lp("veritysec artifact ad v2", scope, environmentID, artifactID, digest, part). `lp` length-prefixes every field with a 4-byte big-endian length.
  - Identity per file kind:
    - Chunk (`scope=chunk`): environment id, artifact id, chunk sequence. Per-artifact subkeys.
    - Object (`scope=object`): environment id and plaintext SHA-256 (in the AD, appended at Finish because the digest is known only after streaming). Objects are content-addressed and deduplicated within an environment, so they are bound to environment + content, not to one artifact id. There is no revision field in the schema; the chunk sequence is the only "part" counter.
- Opening requires the caller's expected identity (`openOptions.id`), taken from the artifact row (`Store.Open`, new `Store.OpenChunk`, recovery paths). A v2 file opened without an identity fails.
- New rows record scheme `aes-256-ctr-hmac-sha256+bound-v2` and require a v2 file, so a legacy file cannot be substituted (downgrade). Rows with the old scheme string accept both formats.
- Object dedup: an existing object at the content address is reused only if it authenticates under the v2 identity and hashes to the same digest; otherwise it is atomically replaced.

### Digest check

`Store.Open` attaches the row's plaintext SHA-256 and size to a finalized artifact's `Content`. `Content.Authenticate()` reads the content once (forcing every MAC), compares digest and size, and caches the result (success or failure). `Read`/`ReadAt` on such content call it first, so no byte is released before the check. The download handler and the processing loop use it; the processing loop now opens once instead of verify-then-reopen. Plaintext downloads now cost one extra sequential read pass (hash) before serving; `Store.Verify` deliberately bypasses the gate so it can report the observed digest.

### Immutability

- Finalized objects are chmod 0400 before the atomic rename into place. Readers use `os.Open` (O_RDONLY); no code path reopens a finalized object for writing.
- A retained fd is used for verify and all reads. At verification the file's (size, mtime, ctime, inode) is recorded; every later read re-stats the fd and refuses (clearing the buffer) if it changed. ctime cannot be set from user space, so an in-place write is detected even if mtime is restored.

### What this does NOT prevent

- A process with the same uid (or root) can chmod and rewrite or delete the file. 0400 is a guard against accidents and unprivileged writers, not a security boundary.
- In-place edits are caught because the MAC key is secret: without the key an attacker cannot produce a valid trailer, and the post-verification stamp check catches edits made after verification. There is a small window between the stamp check and the return of a read in which a concurrent write is not detected for that single call; the next call fails.
- Whole-file replacement is caught by identity binding plus the digest check. Replacing the file with another valid file for the same environment and same content digest is indistinguishable from the original (it is the same content).
- Anyone who can write both the database row and the object can still make a self-consistent pair only if they also hold the master key (v2) . Plaintext (non-encrypted) deployments get the digest check only, no MAC, and an attacker who can edit both file and row is not detected.
- Unlinking or renaming the object while a handle is open changes its ctime, so that handle then refuses further reads (fail closed, not a leak).
- Platforms other than Linux have no ctime in the stamp (size, mtime and inode only).
- Rows written before this change keep the legacy scheme and legacy files; they have no identity binding (only the digest check protects them). Rewrapping them is not implemented.

### Adversarial matrix

| Attack | Result | Test |
|---|---|---|
| A's object copied over B's path (different environment) | read fails | `TestCopiedObjectAcrossArtifactsAndEnvironmentsIsRejected` |
| A's object copied over B's path (same environment, different content) | read fails | same |
| Handler download of a copied object | HTTP 500, no leak | `TestDownloadRejectsObjectCopiedFromAnotherArtifact` |
| Row's environment association changed | fails | `TestRowTamperingIsRejected/environment_association_changed` |
| Row points at another artifact's object / carries its digest | fails | `.../row_points...`, `.../row_digest_and_object_swapped...` |
| Expected digest, size altered or cleared | fails | `.../expected_digest_altered`, `_size_`, `digest_cleared` |
| Chunk of artifact A placed in artifact B; chunks reordered | fails | `TestChunkSwapAcrossArtifactsAndPositionsIsRejected` |
| Path replaced after verification, before consumption | forged bytes never released | `TestReplacementAfterVerificationDoesNotReleaseUnauthenticatedBytes` |
| In-place edit after verification, concurrent readers (-race) | refused, buffer cleared, no divergent bytes | `TestInPlaceEditAfterVerificationIsDetectedUnderConcurrency` |
| Legacy v1 object | opens; wrong digest fails; refused for a v2 row | `TestLegacyFormatObjectStillOpensButCannotSatisfyBoundRow` |
| v2 file opened without identity | fails | `TestBoundFileRequiresCallerIdentity` |
| Object permissions | 0400 | `TestFinalizedObjectIsReadOnlyAndRoundTrips` |
