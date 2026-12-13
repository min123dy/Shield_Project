# Picocrypt audit scope and Shield 3.3.0

2026-12-13 · [한국어 및 검토 파일 SHA-256](../11_Picocrypt_보안_검토.md)

**Use the default v2 for general storage and older readers.** Prioritize a unique long password,
a separately stored random key file when appropriate, and tested backups. Optional v3 adds a second
payload cipher at a CPU and compatibility cost. All recipients need Shield 3.3.0 or later for v3.
Neither format reads Picocrypt volumes.

## What the audit covered

The [Radically Open Security report](https://github.com/Picocrypt/storage/blob/main/Picocrypt.Audit.Report.pdf)
dated 4 September 2024 covers three days of work on original Picocrypt commit `7e403a2` (pp. 2, 4–7, 15–16).
It recommends remediation and a retest. [NG describes the same limit](https://github.com/Picocrypt-NG/Picocrypt-NG/blob/main/README.md#ai-usage).
No independent report for the later NG v2 changes or PCV3 was identified in the supplied material or its cited sources.
The following is a source comparison and a first-party review of Shield. Shield has no independent audit of this construction.

| ID | Severity | Observation | Shield response |
| --- | --- | --- | --- |
| PCC-003 | Moderate | Ignored random read error | Every key-grade draw requires OS randomness. Failure stops the operation. |
| PCC-001 | Low | Header integrity | Authenticate the selected slot and metadata, bind the metadata tag to every chunk. The random spare slot is outside this coverage. |
| PCC-002 | Low | Header input bounds | Check the fixed 719-byte header, bounded KDF, reserved bytes, lengths, exact size and the supported pairs of version and algorithm. |
| PCC-004 | Low | Processing before authentication | Authenticate each chunk before inner CTR. Selected extraction now verifies the entire payload first. Listing verifies only accessed chunks. |
| PCC-005 | N/A | Comment size | No public comment field. The encrypted name has a 255-byte limit, UTF-8 checks and validated reserved space. |
| PCC-006 | N/A | Stored key hash | No separate verifier hash. Slot authentication still allows offline testing of a guessed credential. |

### Supplied revisions

- Original Picocrypt `2b92b84b5d7b95a578330a76d5a2ea6c261f678f`. The supplied `src/Picocrypt.go` checks
  random read errors and caps comment length. Its Paranoid mode combines Serpent-CTR, XChaCha20 and HMAC-SHA3.
  The reader compares a key hash and checks the payload MAC at the end of processing.
- NG `339861ccf089a7f2fb9f78de3845714858721153`. The [internals](https://github.com/Picocrypt-NG/Picocrypt-NG/blob/main/Internals.md)
  describe how legacy NG v2 key files contribute to XChaCha20 confidentiality while the MAC, Serpent and rekey
  schedule use password-derived material alone. PCV3 uses a random volume key and purpose-labelled derivation.
  We compared the [security contract](https://github.com/Picocrypt-NG/Picocrypt-NG/blob/main/docs/SECURITY_CONTRACT.md)
  with `pcv3credential/keys.go`, `pcv3crypto/stream.go` and `pcv3/records.go` under
  `src/internal/pcv3operation/internal/`. Ordinary output requires header, record and final authentication.
  Shield v2 is unrelated to NG v2. We read source and documentation without running bundled code.

## Choosing a control

| Control | Benefit | Cost or residual risk |
| --- | --- | --- |
| Long password plus separate random key file | Better resistance to guessing after a container leak | Losing either can lock you out. Back up both separately. |
| Increase Argon2id PIM | More work per guess | More time on each open. Remember the PIM. Default 12, 3 + PIM passes, 256 MiB and four lanes. |
| Default v2 | Authenticated encryption and compatibility | One payload cipher |
| Optional v3 | An isolated leak of the outer payload key still leaves the inner stream | CPU, implementation complexity, older readers, unchanged envelope |
| Full verification before extraction | Detect damage outside a selection | Full read even for one small item. Enabled in both formats. |
| Standalone CTR or forced output | Possible partial recovery | Unauthenticated output is unsafe. Excluded. |
| Repair codes and backups | Accidental damage and loss | Extra space. Keep backups. Repair codes do not replace authentication and are outside this release. |

See [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106), [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869),
[RustCrypto Serpent](https://docs.rs/serpent/0.6.0/serpent/) and [CTR](https://docs.rs/ctr/0.10.1/ctr/).

## Interoperability details

1. Use the v2 slot and metadata envelope. A key file digest, if supplied, is the Argon2id secret.
   Opening the slot recovers the random 32-byte per-file DEK. Accept only authenticated (version, algorithm)
   pairs (2, 1) and (3, 2). No fallback after a failed authentication.
2. Derive two 32-byte v3 payload keys with HKDF-SHA3-512 using the 15-byte prefix as salt, the DEK as IKM and
   separate ASCII info strings `SHIELD-v3-DATA/Serpent-256-CTR` and `SHIELD-v3-DATA/XChaCha20-Poly1305`.
3. For zero-based chunk i, Serpent-256-CTR uses BE64(i) followed by BE64(block), starting at block 0 and
   ending at most at 4095 within each 64 KiB chunk. Seal this output with XChaCha20-Poly1305. Its nonce is
   prefix || final flag (0 or 1) || BE64(i+1). AAD is ASCII `SHIELD-v3-DATA` || 16-byte metadata tag.
4. Check index, length and outer tag before CTR. Wipe the buffer on failure. Check all chunks including the
   last flag, zero padding and exact size before extraction. Reauthenticate accessed chunks during selection.
   Rewrapping credentials retains the DEK. Full rekey and edits regenerate DEK and prefix while preserving the suite.

Both layers rely on one root key, the existing slot and metadata protection, and one 128-bit authentication tag.
A compromised root key affects both layers. There is no 512-bit security claim. Password guessing costs, malicious
endpoints and copies in snapshots or backups remain concerns. Keep a verified independent copy of important files.

### Independent payload vector

The Rust test `serpent_256_and_v3_interoperate_with_independent_primitives` compares one synthetic final
chunk with libgcrypt 1.10.3 SERPENT256-CTR, Python HMAC-SHA3-512 HKDF and libsodium XChaCha20-Poly1305.
DEK 00 through 1f, prefix 00 through 0e, metadata tag 7b repeated 16 times, index 0x102030405,
plaintext 00 through 22 inclusive. The expected ciphertext followed by its tag is

```text
8631c0beb10783042b430ddfae3f6ebcb3bbb2b76dd95a52dc3e647d0d6e713d7c9c0cbbd7c9e69450164bbc0fa0eb40351785
```

## Local timing

The Windows x64 release code sealed 64 MiB of synthetic input in 64 KiB chunks in memory.
After one warm-up per format, five alternating-order trials gave median v2 throughput of about
1,330 MiB/s (48 ms) and v3 throughput of 122 MiB/s (523 ms). On this machine payload sealing
alone took about 10.9 times as long. This excludes I/O, compression, Argon2id and restore verification.
Actual end-to-end costs vary with hardware and input.
