# Shield SDK 3.4.1

[한국어](#한국어) · [English](#english) · [C ABI](#c-abi)

## 한국어

3.4.1에서 새 비밀번호에는 제어문자를 사용할 수 없습니다. 예전에 탭 등을 사용한 파일은 기존 입력 그대로 SDK로 복원하세요. 분할하지 않는 파일은 조각 번호가 붙은 이름으로 저장할 수 없습니다.

앱과 같은 형식의 `.shd`를 만들고, 전체 암호문을 검증하거나 기존 폴더 안으로 복원합니다.
Windows x64 패키지에는 `shield_sdk.dll`과 MSVC용 `shield_sdk.lib`가, Linux x86_64 패키지에는
`libshield_sdk.so`가 있습니다. 두 패키지 모두 C/C++ 헤더, C 예제와 Python 래퍼를 포함합니다.

기존 호출은 기본 형식 v2를 만듭니다. v3 본문 암호화에는 C의 `shield_encrypt_serpent_utf8` 또는
Python의 `sdk.encrypt(src, dst, password, serpent=True)`를 사용하세요. 받는 사람도 3.3.0 이상이 필요합니다.
이전 DLL이나 .so로 이 옵션을 요청하면 Python 래퍼가 오류를 반환합니다. 검증과 복호화 함수는 같습니다.

1. 압축을 풀기 전에 신뢰하는 공개키로 패키지의 `.sig`를 검증합니다. 플랫폼별 패키지를 전용 폴더에 풉니다.
2. C에서는 `shield.h`를 포함하고 아래 명령으로 예제를 빌드합니다. Windows에서는 실행 파일과 DLL을
   같은 신뢰할 수 있는 앱 폴더에 두세요. Linux에서는 앱이 사용하는 glibc 버전과 아키텍처를 확인하세요.
3. Python에서는 라이브러리와 `shield.py`를 같은 폴더에 두고 `python shield.py`를 실행합니다.
   임시 폴더에서 일반 파일은 v2와 v3로, 분할 파일은 중간 조각으로 검증·복원하고 원본과 비교합니다.

경로는 UTF-8입니다. 복호화할 때 파일명이 겹치면 새 이름을 사용하므로 실제 반환 경로를 사용하세요.
새 비밀번호는 앱에서 경고가 나오는 경우에도 거부합니다. 복호화할 때는 처음 사용한 PIM과 키 파일이
필요합니다. ABI 1은 키 파일 한 개를 선택적으로 지원합니다. 원본 파일 삭제와 업데이트는 제공하지 않습니다.

3.4.0부터 `sdk.encrypt(src, dst, password, split_bytes=100 * 1024**2)`로 분할 저장할 수 있습니다.
목적지는 새 `.shd` 경로이고, 반환값은 첫 조각의 경로입니다. 모든 조각의 원래 이름을 유지하고
같은 폴더에 두면 `verify`와 `decrypt`에 어느 조각이든 전달할 수 있습니다. 출력에 필요한 공간 외에
분할 전 암호문 한 벌이 들어갈 여유 공간도 준비하세요. 조각의 개수와 이름은 외부에 보입니다.

## English

Version 3.4.1 rejects control characters in new passwords and reserves numbered output names for split sets. Restore older files using the original SDK input, including any tabs.

Use the same container format as the desktop application. Verify the detached OpenPGP signature of the
SDK archive with a previously trusted key before extraction. Place the library in a trusted application
directory. The Linux x86_64 release needs glibc 2.39 or later. Build from source for older systems.
Build for the same architecture as the host. The library does not install a service, launch
the GUI or fetch updates. It uses the Shield user data directory for file locks and recovery records.

The original ABI 1 functions still write v2. To add a Serpent-256-CTR payload layer, call
`shield_encrypt_serpent_utf8` or `sdk.encrypt(src, dst, password, serpent=True)`. This v3 format
requires Shield 3.3.0 or newer on both ends. The Python wrapper raises an error if the library lacks
the extension. Decryption and verification select the format automatically.

### Split files in 3.4.0

Use `first = sdk.encrypt(src, dst, password, split_bytes=100 * 1024**2, serpent=True)` for
100 MiB parts. Omit `serpent=True` for v2. Use a new `.shd` destination and a positive multiple of
1024 bytes, with at most 999,999 parts. Allow room for the full temporary ciphertext plus all parts.
The returned path ends in `.shd.000001`. Keep every part together with its original name and pass
any one to `verify` or `decrypt`. Part names and counts are visible. Both operations require 3.4.0
for split input. The Python wrapper rejects split requests when the loaded library lacks the new symbol.

### Python 3

Run `python shield.py` to check a disposable round trip. For your own files, change the paths below.
Use a fresh container path and an existing destination directory. A call raises `ShieldError` with a
numeric `code` on failure. Read `last_message` after success to see any warnings, including skipped entries.

```python
from getpass import getpass
from pathlib import Path
from shield import Shield

sdk = Shield()
password = bytearray(getpass("Password > "), "utf-8")
try:
    sealed = sdk.encrypt(Path("report.txt"), Path("report.shd"), password)
    print(sdk.last_message)
    sdk.verify(sealed, password)
    restored = sdk.decrypt(sealed, Path("."), password)
    print(restored)
finally:
    password[:] = bytes(len(password))
```

Use the same optional `pim=12, key_file=None` arguments for all three calls. Avoid storing secrets in
script files, logs or arguments. Python cannot guarantee erasure of immutable strings or internal copies.

## C ABI

Run these examples from the extracted SDK directory. The default C example prints the version and
checks ABI compatibility. The `shield_example` function shows how to use the three operations together.

**Windows x64** · Visual Studio Developer Command Prompt

```bat
cl /W4 /utf-8 example.c shield_sdk.lib
example.exe
```

**Linux x86_64** · glibc

```sh
cc -std=c11 -Wall -Wextra example.c -L. -lshield_sdk -Wl,-rpath,'$ORIGIN' -o example
./example
```

Use normal C alignment and calling convention. Check `shield_abi_version() == SHIELD_ABI_VERSION`
before passing a `shield_credentials` record. Pointers must stay valid and immutable until return.
Use NUL-terminated UTF-8 paths and provide the password byte count without a terminator. The password
limit is 256 UTF-8 bytes both before and after NFC normalization. PIM ranges from 0 to 64.
The library checks the application's password policy for new containers and rejects all warnings.
The caller owns and wipes the original password. Do not free strings returned by the library.

| Operation | Result |
| --- | --- |
| `shield_encrypt_parts_utf8` | Split into numbered parts. Pass the part size in bytes and 0 for v2 or 1 for v3. The output path points to the first part. ABI 1 extension since 3.4.0. |
| `shield_encrypt_serpent_utf8` | Create v3 with an additional Serpent-256-CTR payload layer. Available since 3.3.0. |
| `shield_encrypt_utf8` | Create a new container from one file or folder. Existing destinations are refused. |
| `shield_verify_utf8` | Authenticate the header and all encrypted chunks without extracting content. |
| `shield_decrypt_utf8` | Restore one container under an existing directory without replacing existing entries. |
| `shield_last_output` | Actual output path, including any collision suffix. Empty after verification or failure. |
| `shield_last_message` | Human-readable details and warnings. Copy both strings on the same thread before the next operation. |

| Return | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Invalid argument, path encoding or credentials record |
| 2 | New password rejected |
| 3 | Busy, retry after the other job finishes |
| 4 | Authentication or container size check failed |
| 5 | Operation failed, inspect the message |
| 6 | Internal error |

Run operations off the UI thread. Each library instance accepts one job at a time. Budget at least
256 MiB for Argon2id plus compression, working data and host memory. Keep the library loaded for the
host process lifetime. Use absolute paths if another thread might change the current directory.
Verify authenticates encrypted content. To test extractability, restore a sample to a separate directory
and compare the result before relying on your backup.

### Build from source

```sh
cargo build --release --locked -p shield-sdk
cargo test --release --locked -p shield-sdk
```

The raw Windows import library is `target/release/shield_sdk.dll.lib`. Packaging renames it to
`shield_sdk.lib`. On Linux use `target/release/libshield_sdk.so`. The public header is in
`crates/shield-sdk/include/shield.h`. The workspace build scripts include the `sdk` variant by default.
