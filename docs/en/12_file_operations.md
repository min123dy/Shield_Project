# Working with files in Shield 3.4.0

[한국어](../12_파일_처리.md) · [SDK](../../crates/shield-sdk/README.md)

| Goal | Choose | Needed for recovery |
| --- | --- | --- |
| Keep a folder hierarchy including empty folders | Bundle, the default | One container |
| Meet an upload limit | Split output | All parts of that container |
| Download only certain files later | Recursive, one container per file | The chosen file's container or all its parts |
| Keep each top-level selection together | `--separate` | The corresponding container |

## Save the password first

Open the generator on the encryption or password change screen. The default is 24 characters. Choose
8–256 characters and at least one class. Each selected class appears at least once. Similar characters
`0 O 1 I l |` are excluded by default. Generating replaces both password fields. Reveal the result,
store it separately in a password manager and confirm you have saved it. Shield does not automatically
save or copy the password. The existing password policy still applies.

```sh
shield generate --length 32 --sets ulds
```

The letters mean uppercase, lowercase, digits and symbols. Add `--similar` to allow similar characters.
The command requires password reveal permission and an interactive terminal. It refuses JSON, redirection
and quiet mode. Mind screen sharing and terminal scrollback. Keep the original PIM and any key files too.

## Split a large file

```sh
shield encrypt --split 100MiB photos -o backup.shd
shield decrypt --check backup.shd.000001
shield decrypt backup.shd.000001 -o restored
```

1. Choose a new output name ending in `.shd` and a positive whole number of KiB, MiB, GiB or TiB.
   The maximum is 999,999 parts. Create the restore directory before using it.
2. Shield verifies the full temporary ciphertext and reads each part back for comparison.
   Allow enough disk space for the temporary ciphertext and the parts together.
3. Keep every part together starting with `backup.shd.000001`, retaining the names. The last part
   can be shorter. Even a single part has a number. Drop any one on the decryption screen.
4. Shield 3.4.0 and later read parts from the beginning without writing a joined file. Split inputs
   support decryption and integrity checks. To edit or rotate keys, restore to another directory
   and create a new regular container.

Missing or damaged parts can prevent recovery. Splitting adds no redundancy. A forced shutdown
may leave a partial set. Check completion and run a full verification before syncing or sharing.

## Process files individually

```sh
shield encrypt -r photos -o encrypted
shield decrypt -r --check encrypted
shield decrypt -r encrypted -o restored
```

- Shield scans before writing. Recursive encryption skips existing `.shd` files, numbered parts
  and links. Keep key files outside the input tree. Deriving keys separately takes time for many files.
- Group inputs with the same credentials and PIM. Selecting several parts of one set processes it once.
- Results go next to the source by default. An existing output directory collects results in one
  place with collision suffixes. Bundle to preserve relative paths and empty folders.
  Completed items remain after cancellation or failure.
- Split and recursive jobs preserve originals. A full integrity check authenticates the encrypted
  stream without extracting files. Restore a sample to an empty directory and compare with the
  original before relying on a backup. The separate CLI `verify` command checks OpenPGP signatures.

## Privacy and compatibility

The v2 and optional v3 byte layouts are unchanged. Each piece contains a range of the original encrypted
stream. No new public identifier, part header, comment or sidecar index is added. Concatenation in number
order gives a regular container subject to the original format's reader requirements.

**Plausible deniability is not guaranteed.** Extensions, part numbers, sizes, directory structure,
timestamps, recent items and sync history can provide evidence. Individual processing may expose
names and file counts. These changes carry no proof of indistinguishability from random data
and have not received an independent audit.

Picocrypt was a feature reference. These features use Shield's existing randomness, file handling
and authentication code. No Picocrypt source or assets were included. See the [earlier review](11_security_review.md).
