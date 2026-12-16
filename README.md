# Shield 3.4.5

[한국어](#한국어) · [English](#english) · [GitHub Releases](https://github.com/min123dy/Shield_Project/releases/latest)

---

## 한국어

Shield는 Windows와 Linux용 파일·폴더 암호화 프로그램입니다. 파일을 압축한 뒤 XChaCha20-Poly1305로 암호화해 `.shd`
컨테이너에 저장하고, 파일 관리자 창에서 컨테이너 안을 보거나 일부만 꺼내고 파일을 더하거나 뺄 수 있습니다.
창 프로그램(`shield-gui`)과 명령줄 프로그램(`shield`)이 있으며, 두 OS가 같은 파일 형식을 씁니다.

> **릴리스 키 운영 참고**: `keys/release_key.asc`는 유효한 공개키여야 하지만, 별도 서명 부키·만료일·프로젝트 전용
> 사용자 ID·백업 공개키는 빌드나 서명 검증의 필수 조건이 아닙니다. 주 키에 서명 권한이 있으면 주 키로 직접 서명할
> 수 있습니다. 전용 서명 부키와 오프라인 백업 키는 보안 운영을 위한 권장 사항입니다. 서명된 태그 릴리스에는
> 내장 공개키와 일치하는 서명 가능한 비밀키가 여전히 필요합니다. 자세한 내용은 `docs/07_서명키_교체.txt`를 참고하세요.

### 3.4.5에서 달라진 점

- Windows에서 화면 캡처 방지를 켜거나 꺼도 그래픽 가속용 보조 창의 표시 상태가 바뀌지 않도록 수정했습니다.
- **설정 → 보안 → 암호화 탭의 기본값을 설정 비밀번호로 잠그기**는 기본으로 켜져 있습니다. 설정 비밀번호를 만들거나 잠금을 푼 뒤 체크를 해제하면 설정이 다시 잠겨도 암호화 기본값 여섯 가지를 바꿀 수 있습니다. 원본 삭제 확인과 다른 보안 설정은 유지됩니다.
- 현재 사용자용 3.4.4에서는 **업데이트 확인**을 누르세요. 개인 설치 3.4.2·3.4.3은 아래 [최신 설치 파일](https://github.com/min123dy/Shield_Project/releases/tag/v3.4.5)을 직접 검증한 뒤 한 번 설치하세요.
- [변경 기록](docs/06_3.4.5_수정_기록.txt) · [테스트 기록](docs/05_테스트_및_점검_기록.txt)

### 3.4.4에서 달라진 점

- **현재 사용자만**으로 설치한 Windows 앱도 이제 업데이트를 받고 검증해 같은 범위로 설치합니다. 설치 확인 후 Shield가 닫히며 관리자 권한을 요청하지 않습니다.
- **3.4.2 또는 3.4.3 개인 설치**에서는 [3.4.4 MSI](https://github.com/min123dy/Shield_Project/releases/download/v3.4.4/Shield_v3.4.4_x64.msi)와 [서명](https://github.com/min123dy/Shield_Project/releases/download/v3.4.4/Shield_v3.4.4_x64.msi.sig)을 직접 받아 검증하고 **현재 사용자만**을 선택해 한 번 업데이트하세요. 기존 설치를 제거할 필요는 없습니다.
- 포터블과 단독 콘솔에는 수동 업데이트 방법을 안내합니다. [변경 기록](docs/06_3.4.4_수정_기록.txt) · [테스트](docs/05_테스트_및_점검_기록.txt)

### 3.4.3에서 달라진 점

- 여러 파일이나 폴더를 선택하면 **파일 하나로 묶기**가 기본으로 선택됩니다. 탐색기에서 열어도 추가 질문 없이 목록을 편집할 수 있습니다.
- 3.4.2 이하의 묶기 설정은 한 번 초기화됩니다. 항목별 파일을 원하면 목록 아래에서 **각각 따로**를 선택하세요. 이후에는 선택한 방식을 기억합니다.
- [3.4.3 변경 기록](docs/06_3.4.3_수정_기록.txt) · [테스트 기록](docs/05_테스트_및_점검_기록.txt)

### 3.4.2에서 달라진 점

- **설정 → 보안**에서 설정 비밀번호를 만들거나 잠금을 푼 뒤 **설정 → 암호화**를 여세요. 압축 강도, 기본 PIM, 새 키 파일 크기, 원본 삭제 기본값, 덮어쓰기 횟수와 결과 파일 이름은 인증해야 바꿀 수 있습니다.
- **업그레이드 전 확인**. 설정 비밀번호 없이 저장한 암호화 기본값은 초기화됩니다. 기존 컨테이너에 사용한 PIM과 키 파일을 보관하세요. [설정과 복구 안내](docs/03_사용_방법.txt)
- Ubuntu 등 Linux에서는 암호화 창과 파일 관리자의 시작 크기를 1104×744로 늘렸습니다. Windows는 1040×700을 유지합니다.
- 상단 탭을 원래 순서로 복원했습니다. **업데이트 확인**은 **파일 관리자** 버튼 왼쪽에 있습니다.
- Windows MSI에서 **현재 사용자만** 또는 **모든 사용자**를 선택하세요. 3.4.1까지의 MSI를 업그레이드하려면 **모든 사용자**를 선택합니다. 3.4.2와 3.4.3 개인 설치에서만 다음 버전을 수동으로 설치해야 합니다.
- [3.4.2 변경 기록](docs/06_3.4.2_수정_기록.txt) · [이전 버전 상세 점검](docs/13_3.4.1_보안_점검.md) · [보안 점검 기록](docs/09_보안_분석_보고서.txt)

### 3.4.0에서 추가한 기능

- **비밀번호 생성기**에서 길이와 문자 종류를 정하고 생성한 값을 따로 보관하세요. CLI에서는 `shield generate --length 32 --sets ulds`를 실행합니다.
- **출력 파일 분할**을 켜거나 `shield encrypt --split 100MiB photos -o backup.shd`를 실행하세요. 모든 조각을 한 폴더에 모은 뒤 어느 한 조각을 복호화 화면에 놓으면 됩니다.
- **하위 폴더까지 파일별로 암호화**하면 필요한 파일만 골라 복원할 수 있습니다. 기본 설정은 여러 항목을 하나로 묶습니다.
- **전체 무결성만 검사**하거나 `shield decrypt --check backup.shd.000002`로 디스크에 내용을 풀지 않고 검사하세요. 분할과 하위 폴더 개별 처리에서는 원본을 보존합니다.

분할·개별 처리로 파일명, 개수와 크기가 드러날 수 있습니다. [사용법과 개인정보 보호 한계](docs/12_파일_처리.md)를 먼저 확인하세요.

### 3.3.0의 주요 변경

기존 파일은 그대로 열립니다. **일반적인 용도에는 기본 형식 v2를 권장합니다.** v3는 암호화 화면에서
**본문에 Serpent-256-CTR 추가**를 선택하거나 `shield encrypt --serpent 문서.txt`로 만듭니다.
**받는 사람도 Shield 3.3.0 이상이 필요합니다.** 복호화할 때는 형식을 자동으로 확인합니다.

- v3 본문은 용도별로 분리한 키로 Serpent-256-CTR과 XChaCha20-Poly1305를 차례로 적용합니다.
  처리 시간이 늘어납니다. 키 슬롯과 비밀번호 추측 비용은 그대로이며 새 조합은 독립 감사를 받지 않았습니다.
- 일부 파일을 꺼내도 전체 본문을 먼저 검사합니다. `shield list 파일.shd --json`에서 `format`과 `cipher`를 확인할 수 있습니다.
- [감사 결과와 선택 기준](docs/11_Picocrypt_보안_검토.md) · [Windows DLL과 Linux 라이브러리 사용법](crates/shield-sdk/README.md)

| 용도 | 다운로드 |
| --- | --- |
| Windows x64 앱 | [MSI](https://github.com/min123dy/Shield_Project/releases/download/v3.4.5/Shield_v3.4.5_x64.msi) |
| Linux x86_64 앱 | [DEB](https://github.com/min123dy/Shield_Project/releases/download/v3.4.5/shield_v3.4.5_amd64.deb) · [AppImage](https://github.com/min123dy/Shield_Project/releases/download/v3.4.5/Shield_v3.4.5_x86_64.AppImage) |
| Windows SDK | [DLL과 import library](https://github.com/min123dy/Shield_Project/releases/download/v3.4.5/Shield_SDK_v3.4.5_windows_x64.zip) |
| Linux SDK | [공유 라이브러리](https://github.com/min123dy/Shield_Project/releases/download/v3.4.5/Shield_SDK_v3.4.5_linux_x86_64.tar.gz) · glibc 2.39 이상 |

설치하거나 압축을 풀기 전에 [릴리스](https://github.com/min123dy/Shield_Project/releases/tag/v3.4.5)에서 같은 이름의 `.sig` 파일을 받아 신뢰한 공개키로 검증하세요.

### 3.3.0에서 업데이트하기

`shield update --check` 또는 **설정 → 업데이트 → 지금 확인**으로 새 버전을 확인하세요.
기본 설정은 끔입니다. 설치된 MSI나 deb에서 `shield update`를 실행하면 다운로드와 설치 전에 각각 확인합니다.
포터블 exe와 단독 콘솔에서는 새 버전의 릴리스 페이지를 안내합니다.

| 증상 | 확인할 내용 |
|---|---|
| `UnknownIssuer` | 3.3.0은 운영체제의 인증서 신뢰 설정을 사용합니다. 시스템 시각과 HTTPS 검사 제품의 루트 인증서를 확인하세요. WSL은 Windows와 인증서 저장소가 다릅니다. |
| 3.0.0에서 3.1.0 서명 거부 | 기존 프로그램에 새 서명 부키가 없습니다. 신뢰할 수 있는 경로로 공개키 지문을 대조하고 서명된 설치 파일을 직접 검증한 뒤 한 번 수동 설치하세요. |
| 다운로드 버튼이 없음 | 현재 설치 형태와 아키텍처에 맞는 패키지, 서명, v2 매니페스트가 모두 있는지 확인하세요. |

이 저장소의 소스 버전과 최신 공개 릴리스 버전은 다를 수 있습니다. 아래 파일명은 3.4.5 빌드 예시입니다.
실제 배포 파일은 [릴리스 목록](https://github.com/min123dy/Shield_Project/releases)에서 확인하세요.
자세한 내용은 [수정 기록](docs/06_3.4.5_수정_기록.txt)과 [보안 점검](docs/09_보안_분석_보고서.txt)에 있습니다.

### 3.1.0 최종에서 바뀐 것

- **완전삭제**: 파일·폴더를 덮어쓴 뒤 지우는 기능(GUI 탭, `shield wipe`, 우클릭 "SHIELD로 완전삭제"). 경고 -> 한계
  확인 -> 6자 코드 3단계, 시스템 폴더·드라이브 루트·홈 루트는 거부. SSD·스냅숏·클라우드에서는 물리적 삭제를 보장하지
  않습니다. 설계: `docs/10_완전삭제_설계.txt`.
- **업데이트 매니페스트 v2**: 발행·만료·최소 버전·릴리스 ID·폐기 키로 재생·롤백을 거부합니다(v1은 3.0.0용으로 함께 게시).
- **CLI `--allow-weak`**: 약한 새 비밀번호는 터미널에서 답하거나 `--allow-weak`일 때만 씁니다(`--yes`로는 안 됨).
- **검토 항목 A-J와 추가 분석 수정**: 크기 제한 읽기, Linux 설정 폴더 검사(/tmp 폴백 삭제), 파일 이름 위장 문자,
  CI 고정·출처 증명, 빌드 경로 재매핑 등. `docs/08_3.1.0_최종_변경_내역.txt`, `docs/09_보안_분석_보고서.txt`.

### 3.0의 새 기능

- **여러 항목 암호화**의 기본값은 **파일 하나로 묶기**입니다. 목록 아래에서 **각각 따로**로 바꾸면 다음 실행에도 선택이 유지됩니다.
- **명령줄 프로그램** `shield`: encrypt, decrypt, list, add, remove, change-password, rekey, keyfile, verify, update,
  entropy, version. 비밀번호는 에코 없이 입력받고, 인자 비밀번호는 기본으로 꺼져 있습니다. GUI 의존성 없는 콘솔 전용 빌드도 있습니다.
- **Linux 판**: deb, AppImage, musl 정적 콘솔. Nautilus·Nemo·Dolphin·Thunar 메뉴, FITRIM, LUKS·스냅숏 확인, XDG 경로.
- **덮어쓰기 삭제**: 3회 또는 7회(매번 선택), 키 영역은 항상 7회, 스냅숏(VSS·btrfs·ZFS·LVM·Timeshift·Snapper) 경고,
  끝나면 TRIM. 키 교체·추가·삭제 뒤의 이전 컨테이너도 덮어씁니다.
- **엔트로피**: OS 난수가 항상 기본이고, 보조 소스는 섞기만 합니다. 소스별로 켜고 끌 수 있고 상태는 정상/약함만 표시합니다.
- **업데이트**(기본 꺼짐): GitHub 릴리스를 HTTPS로 확인하고, 내장 공개키로 OpenPGP 서명·SHA-256을 확인한 뒤 물어보고 설치합니다.
  다운그레이드와 서명 실패는 거부합니다.
- **무결성 검사**: 프로그램 자신의 서명 확인, `shield verify <파일> <서명>`, 키 지문 표시.
- **설정 비밀번호**: 보안 설정은 설정 비밀번호(Argon2id)로 잠기고, 설정 파일 변조는 HMAC-SHA3-512로 감지합니다.

### 암호 구성 (2.1과 같음)

| 항목 | 값 |
|---|---|
| 본문 암호화 | v2 기본 XChaCha20-Poly1305 · v3 선택 Serpent-256-CTR + XChaCha20-Poly1305 |
| 키 유도 | Argon2id v1.3, 256 MiB, 병렬도 4, 반복 3 + PIM (기본 12) |
| 해시·복원 검증 | SHA3-512 |
| 메타데이터 | 암호화 + 헤더 인증 (형식 버전·알고리즘 ID도 안에만) |
| 압축 | LZMA2, Zstandard, 무압축 (자동 선택) |
| 서명 검증 | OpenPGP (rPGP; brainpool은 RustCrypto) |

키는 작업이 끝나면 지우고, 작업마다 비밀번호를 다시 묻습니다. 3.0은 2.x 컨테이너를 그대로 엽니다(1.x 형식은 열지 않음).

### 설치

- Windows: `Shield_v3.4.5_x64.msi` (창 프로그램 + PATH에 `shield`), 또는 `Shield_v3.4.5_x64_portable.exe`,
  `shield-console_v3.4.5_windows_x64.exe`
- Linux: `sudo apt install ./shield_v3.4.5_amd64.deb`, 또는 `Shield_v3.4.5_x86_64.AppImage`, `shield-console_v3.4.5_linux_x64`
- 받은 파일은 `.sig`로 검증하세요: `gpg --verify <파일>.sig <파일>` 또는 `shield verify <파일> <파일>.sig --key <공개키.asc>`

### 빠른 사용

```text
shield encrypt 보고서.pdf 사진/ -o 묶음.shd     여러 항목을 하나로 (--separate: 항목마다)
shield decrypt 묶음.shd -o 풀_폴더
shield list 묶음.shd --json
shield verify 파일 파일.sig
shield wipe 옛자료/ -r                          완전삭제 (터미널에서 세 단계 확인)
shield help                                    전체 도움말과 종료 코드
```

### 빌드

```text
Windows: .\build.ps1 -RepoUrl https://github.com/min123dy/Shield_Project -NoSign
Linux:   bash build.sh --repo https://github.com/min123dy/Shield_Project --no-sign
```

입력: 저장소 URL, 내장할 공개키 `.asc`(기본 `keys/release_key.asc`), 서명 여부, 변형. 서명 개인키는 저장소에 넣지 않고,
CI에서는 내장 공개키와 일치하는 서명 가능한 비밀키를 GitHub Environment 시크릿으로만 씁니다(전용 서명 부키 권장,
필수 아님). 자세한 내용은 `docs/02_빌드_방법.txt`.

라이선스: **Apache License 2.0** (`LICENSE`, Cargo 워크스페이스 메타데이터 및 배포 패키지 기준). 소스 ZIP의 비ASCII 파일명은 UTF-8로 저장합니다.

### 문서

| 파일 | 내용 |
|---|---|
| `docs/01_프로젝트_설명.txt` | 구조, 암호 구성, 형식, 한계 |
| `docs/02_빌드_방법.txt` | 빌드 입력, 스크립트, CI, OS별 확인 목록 |
| `docs/03_사용_방법.txt` | 사용 설명서 (창과 명령줄) |
| `docs/04_설치_안내.txt` | 설치 첫 화면의 주의사항 |
| `docs/05_테스트_및_점검_기록.txt` | 테스트 결과, 발견·수정한 문제, 보안 재점검 |
| `docs/06_3.1.0_수정_기록.txt` | 이전 3.1.0 빌드의 보안 수정과 "SHIELD에서 열기" (항목별 내용, 테스트, 미확인 목록) |
| `docs/07_서명키_교체.txt` | 릴리스 서명 키 운영·교체·백업 키, GitHub 수동 설정 체크리스트 |
| `docs/08_3.1.0_최종_변경_내역.txt` | 이전 3.1.0 빌드 -> 3.1.0 최종 변경, 호환성, 사용자 조치 |
| `docs/09_보안_분석_보고서.txt` | 보안 점검 범위, 새로 찾은 문제, 남은 위험, 실기 미검증 목록 |
| `docs/10_완전삭제_설계.txt` | 완전삭제 흐름, 확인 상태 기계, 차단 목록, 한계, 테스트 대응 |
| `docs/06_3.0.0_수정_기록.txt` | 3.0 변경, 의존성, 엔트로피 소스, OS 지원 표, 라이선스 검토 |
| `docs/en/` | 영어판 |
| `docs/history/` | 2.x 기록 |

### 한계 및 보완 도구 (요약)

같은 사용자 권한의 악성 프로그램, 관리자/root, 커널, 물리적 접근은 막지 못합니다. SSD·COW 파일 시스템·스냅숏·클라우드
폴더에서는 덮어쓰기와 TRIM이 물리적 삭제를 보장하지 않습니다. Linux에서는 설정 MAC 키가 봉인되지 않고 화면 캡처 방지가
없습니다. MSI에는 Authenticode 서명이 없습니다(SmartScreen 경고; GPG `.sig`로 확인). 독립적인 제3자 보안 감사를
받지 않았습니다. 전체 목록은 `docs/01_프로젝트_설명.txt` 7절, 보안 분석은 `docs/09_보안_분석_보고서.txt`.

Shield는 `.shd` 파일·폴더 컨테이너의 암호화와 자체 완전삭제 기능을 제공하지만, **브라우저 캐시나 최근 파일·문서 열람 기록 등
운영체제 및 다른 프로그램이 별도로 관리하는 사용 흔적을 검색하거나 삭제하지 않습니다.** 이러한 항목의 정리가 필요하다면
별도 시스템 정리 도구인 [BleachBit](https://www.bleachbit.org/)를 보완적으로 사용할 수 있습니다. 정리 대상과 옵션을
확인한 뒤 사용하세요. BleachBit 역시 모든 사용 흔적의 제거 또는 복구 불가능성을 보장하지는 않습니다.

또한 Shield는 **디스크 전체 암호화나 파티션·장치 자체를 암호화하는 기능을 제공하지 않습니다.** 운영체제 드라이브를
포함한 전체 디스크 암호화 또는 별도의 암호화 볼륨/컨테이너가 필요하다면 [VeraCrypt](https://www.veracrypt.fr/)를
검토할 수 있습니다. VeraCrypt는 Shield와 목적 및 저장 형식이 다른 별도 프로젝트이며, 두 프로그램은 상호 보완적으로
사용할 수 있습니다.

---

## English

Shield encrypts files and folders on Windows and Linux. Items are compressed, encrypted with XChaCha20-Poly1305 and
stored in a `.shd` container; the file manager window browses containers, extracts some items and adds or removes
files. There is a windowed program (`shield-gui`) and a command-line program (`shield`); both OSes share one file format.

> **Release-key operations**: `keys/release_key.asc` must be a valid public key, but a separate signing subkey, expiry,
> project-specific user ID and backup public key are not prerequisites for building or verifying signatures. A primary
> key with signing capability can sign directly. A dedicated signing subkey and an offline backup key are recommended
> operational hardening, not mandatory gates. A signed tag release still needs a signing-capable secret key matching
> the embedded public key. See `docs/en/07_key_rotation.txt`.

### What's new in 3.4.5

- On Windows, switching capture protection on or off leaves graphics helper windows alone.
- **Settings → Security → Require the settings password to edit encryption defaults** starts on. Create or unlock the settings password and clear the checkbox to edit the six encryption defaults even when settings lock again. Deletion confirmations and other security settings still apply.
- Per-user installations of 3.4.4 can use **Check for updates**. For per-user installations of 3.4.2 or 3.4.3, verify and install the [latest MSI](https://github.com/min123dy/Shield_Project/releases/tag/v3.4.5) manually once.
- [Changes](docs/en/06_changes_3.4.5.txt) · [Tests](docs/en/05_test_and_audit.txt)

### What's new in 3.4.4

- Windows **Just me** installations can now download and verify updates, then install them for the current user after confirmation without requesting elevation.
- **Upgrading a per-user copy of 3.4.2 or 3.4.3** requires one manual update. Download the [3.4.4 MSI](https://github.com/min123dy/Shield_Project/releases/download/v3.4.4/Shield_v3.4.4_x64.msi) and its [signature](https://github.com/min123dy/Shield_Project/releases/download/v3.4.4/Shield_v3.4.4_x64.msi.sig), verify the signature and select **Just me**. Keep your existing installation.
- Portable and standalone copies explain when to download manually. [Changes](docs/en/06_changes_3.4.4.txt) · [Tests](docs/en/05_test_and_audit.txt)

### What's new in 3.4.3

- Multiple files and folders go into **One container** by default. Explorer opens the editable list directly.
- The grouping choice resets once on upgrade from 3.4.2 or earlier. Select **One per item** below the list for separate outputs. Shield remembers your choice from then on.
- [3.4.3 changes](docs/en/06_changes_3.4.3.txt) · [Test results](docs/en/05_test_and_audit.txt)

### What's new in 3.4.2

- Set or unlock the settings password in **Settings → Security** to edit all six encryption defaults, including overwrite passes. This is required even on a fresh installation.
- Keep your PIM and key files before upgrading. Encryption defaults previously saved without a settings password return to defaults. See [profile recovery](docs/en/03_usage.txt).
- Linux now requests 1104×744 logical points for the main window and File Manager. Windows retains 1040×700.
- Tabs follow their original left-to-right order. **Check for updates** stays next to **File Manager**.
- Choose **Just me** or **Everyone** in the Windows MSI. Select **Everyone** when upgrading an MSI through 3.4.1. Per-user installations of 3.4.2 and 3.4.3 require a manual upgrade.
- [Changes](docs/en/06_changes_3.4.2.txt) · [Security review](docs/en/09_security_report.txt)

### Features introduced in 3.4.0

- Choose the length and character classes in the password generator or run `shield generate --length 32 --sets ulds`. Keep the result in a safe place.
- Split an encrypted file with `shield encrypt --split 100MiB photos -o backup.shd`. Keep all parts together and drop any one of them on the decryption screen.
- Use `shield encrypt -r photos` to make a separate container per file, including files in subfolders. The default still creates one bundle.
- Authenticate the entire stream without extracting files with `shield decrypt --check backup.shd.000002`. Splitting and recursive jobs preserve originals.

File names, counts and sizes can reveal information. See [file operations and privacy limits](docs/en/12_file_operations.md).

### What's new in 3.3.0

**Keep the default v2 for general use and compatibility.** To create a v3 file, select Serpent on the encryption
screen or run `shield encrypt --serpent document.txt`. **Every reader needs Shield 3.3.0 or later for v3.**
Opening a file detects its authenticated format automatically.

- Optional v3 applies Serpent-256-CTR before XChaCha20-Poly1305 with separate payload keys. This costs CPU time.
  Key slots and password guessing costs are unchanged. The composition has not been independently audited.
- Selected extraction verifies the entire body first. See `format` and `cipher` in `shield list file.shd --json`.
- Read the [audit scope and decision guide](docs/en/11_security_review.md).
- Embed Shield through the [C ABI or Python wrapper](crates/shield-sdk/README.md). The [release](https://github.com/min123dy/Shield_Project/releases/tag/v3.4.5) includes a Windows x64 DLL and a Linux x86_64 shared library for glibc 2.39 or later. Verify the matching detached signature before extraction.

### Updating from 3.3.0

Run `shield update --check` or open **Settings → Updates → Check now**. Automatic checks are off by default.
The installed MSI and deb versions ask before downloading and installing via `shield update`.
Standalone consoles and portable Windows builds offer the release page.

| Symptom | What to check |
|---|---|
| `UnknownIssuer` | The updater uses platform trust. Check the clock and any approved HTTPS inspection root. WSL has its own certificate store. |
| 3.0.0 rejects the 3.1.0 signature | The old binary lacks the signing subkey. Check the public key fingerprint independently, verify a signed package and install it manually once. |
| No download button | The release needs a matching installer, a v2 manifest and both signatures for the architecture and installation type. |

The filenames below illustrate a 3.4.5 build. See [published releases](https://github.com/min123dy/Shield_Project/releases)
for available downloads, [changes](docs/en/06_changes_3.4.5.txt) for migration and the
[security report](docs/en/09_security_report.txt) for scope and limitations.

### Changed in 3.1.0 final

- **Secure delete**: overwrite and then delete files and folders (GUI tab, `shield wipe`, context menu "Secure delete
  with SHIELD"). Three steps: warning -> limits -> 6-character code; system folders, drive roots and home roots are
  refused. Physical erasure is not guaranteed on SSDs, snapshots or cloud folders. Design: `docs/en/10_secure_delete_design.txt`.
- **Update manifest v2**: issue time, expiry, minimum version, release ID and revoked keys refuse replay and rollback (v1
  is still published for 3.0.0).
- **CLI `--allow-weak`**: a weak new password is used only after a terminal answer or with `--allow-weak` (not `--yes`).
- **Review items A-J and further fixes**: bounded reads, Linux config folder checks (no /tmp fallback), spoofing
  characters in file names, pinned CI with provenance attestations, build path remapping and more.
  `docs/en/08_changes_3.1.0_final.txt`, `docs/en/09_security_report.txt`.

### New in 3.0

- **Several items at once** go into **One container** by default. Choose **One per item** below the list to create
  separate containers. Shield remembers your choice.
- **Command-line program** `shield`: encrypt, decrypt, list, add, remove, change-password, rekey, keyfile, verify,
  update, entropy, version. Passwords are read without echo; argument passwords are off by default. A console-only build
  without GUI dependencies exists too.
- **Linux version**: deb, AppImage, static musl console. Nautilus, Nemo, Dolphin and Thunar entries, FITRIM, LUKS and
  snapshot checks, XDG paths.
- **Overwrite deletion**: 3 or 7 passes (chosen each time), key areas always 7, snapshot warnings (VSS, btrfs, ZFS, LVM,
  Timeshift, Snapper), TRIM at the end. The old container after rekey, add and delete is overwritten too.
- **Entropy**: the OS RNG is always the base; extra sources are only mixed in, can be switched per source and show
  Normal / Weak only.
- **Updates** (off by default): GitHub releases over HTTPS; the OpenPGP signature and SHA-256 are checked with the
  built-in key, then you are asked before installing. Downgrades and bad signatures are refused.
- **Integrity**: the program's own signature check, `shield verify <file> <signature>`, the key fingerprint shown.
- **Settings password**: security settings are locked by a settings password (Argon2id); edits of the settings file are
  detected with HMAC-SHA3-512.

### Cryptography (same as 2.1)

| Item | Value |
|---|---|
| Payload | v2 default XChaCha20-Poly1305 · v3 optional Serpent-256-CTR + XChaCha20-Poly1305 |
| Key derivation | Argon2id v1.3, 256 MiB, parallelism 4, iterations 3 + PIM (default 12) |
| Hash, restore check | SHA3-512 |
| Metadata | encrypted + header authentication (format version and algorithm IDs only inside) |
| Compression | LZMA2, Zstandard, stored (automatic) |
| Signature verification | OpenPGP (rPGP; brainpool via RustCrypto) |

Keys are wiped after each task and the password is asked for every task. 3.0 opens 2.x containers unchanged (not 1.x).

### Install

- Windows: `Shield_v3.4.5_x64.msi` (windows + `shield` on PATH), or `Shield_v3.4.5_x64_portable.exe`,
  `shield-console_v3.4.5_windows_x64.exe`
- Linux: `sudo apt install ./shield_v3.4.5_amd64.deb`, or `Shield_v3.4.5_x86_64.AppImage`, `shield-console_v3.4.5_linux_x64`
- Verify downloads with the `.sig`: `gpg --verify <file>.sig <file>` or `shield verify <file> <file>.sig --key <key.asc>`

### Quick use

```text
shield encrypt report.pdf photos/ -o all.shd    several items into one (--separate: one per item)
shield decrypt all.shd -o out_dir
shield list all.shd --json
shield verify file file.sig
shield wipe old/ -r                             secure delete (three confirmation steps on the terminal)
shield help                                     full help and exit codes
```

### Build

```text
Windows: .\build.ps1 -RepoUrl https://github.com/min123dy/Shield_Project -NoSign
Linux:   bash build.sh --repo https://github.com/min123dy/Shield_Project --no-sign
```

Inputs: repository URL, the public key `.asc` to embed (default `keys/release_key.asc`), signing yes/no, variants. The
signing private key never goes into the repository; CI receives a signing-capable secret key matching the embedded
public key through GitHub Environment secrets (a dedicated signing subkey is recommended, not required). Details in
`docs/en/02_build.txt`.

License: **Apache License 2.0** (`LICENSE`, Cargo workspace metadata and packaged notices). Non-ASCII source archive paths are stored as UTF-8.

### Documents

| File | Content |
|---|---|
| `docs/en/01_overview.txt` | layout, cryptography, format, limits |
| `docs/en/02_build.txt` | build inputs, scripts, CI, per-OS checklists |
| `docs/en/03_usage.txt` | user guide (windows and command line) |
| `docs/en/04_install_notes.txt` | notes on the first installer page |
| `docs/en/05_test_and_audit.txt` | test results, bugs found and fixed, security re-audit |
| `docs/en/06_changes_3.1.0.txt` | security fixes of the earlier 3.1.0 build and "Open in SHIELD" (per item, tests, unverified list) |
| `docs/en/07_key_rotation.txt` | release signing key operation, rotation, backup key, GitHub manual settings checklist |
| `docs/en/08_changes_3.1.0_final.txt` | earlier 3.1.0 build -> 3.1.0 final: changes, compatibility, user actions |
| `docs/en/09_security_report.txt` | security review scope, new findings, remaining risks, unverified items |
| `docs/en/10_secure_delete_design.txt` | secure delete flow, confirmation state machine, blocklist, limits, test map |
| `docs/en/06_changes_3.0.0.txt` | 3.0 changes, dependencies, entropy sources, OS support table, license review |
| `docs/` | Korean versions |
| `docs/history/` | 2.x records (Korean) |

### Limits and complementary tools (summary)

Malware running as the same user, administrators/root, the kernel and physical access are out of reach. On SSDs, COW
file systems, snapshots and cloud folders, overwriting and TRIM don't guarantee physical erasure. On Linux the settings
MAC key is not sealed and there is no screen capture protection. The MSI has no Authenticode signature (SmartScreen
warns; check the GPG `.sig`). No independent third-party security audit. Full list: `docs/en/01_overview.txt` section 7;
security analysis: `docs/en/09_security_report.txt`.

Shield encrypts `.shd` file/folder containers and provides its own secure-delete function, but it **does not search for
or remove usage traces managed separately by the operating system or other applications**, such as browser caches and
recent-file or document-opening history. If you need to clean up those items, you can use a separate system-cleaning
utility such as [BleachBit](https://www.bleachbit.org/) as a complementary tool. Review the selected items and options
before running it. BleachBit also cannot guarantee that every usage trace is removed or made unrecoverable.

Shield also **does not provide whole-disk encryption or encryption of an entire partition/device**. If you need to
encrypt an operating-system drive or create a separate encrypted volume/container, consider
[VeraCrypt](https://www.veracrypt.fr/). VeraCrypt is a separate project with a different purpose and storage format;
it can complement Shield rather than replace its file-container workflow.
