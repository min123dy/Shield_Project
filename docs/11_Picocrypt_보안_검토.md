# Picocrypt 감사와 Shield 3.3.0의 암호화 선택

2026-12-13 · [English](en/11_security_review.md)

**일반적인 파일 보관에는 기본 v2를 권장합니다.** 긴 고유 비밀번호와 별도로 보관한 키 파일이
우선입니다. 이미 백업과 복구 절차를 점검했고 본문 암호의 종류를 분산하려는 사용자는 v3를 선택할 수 있습니다.
Shield 3.3.0 이상에서만 v3를 열 수 있습니다. 두 형식 모두 Picocrypt의 PCV 파일과 호환되지 않습니다.

## 감사가 실제로 확인한 범위

Radically Open Security의 [2024-09-04 보고서](https://github.com/Picocrypt/storage/blob/main/Picocrypt.Audit.Report.pdf)
2, 4–7, 15–16쪽에 따르면 대상은 원본 Picocrypt `7e403a2`이고 총 투입량은 3일입니다.
중간 1건, 낮음 3건, 위험도 미지정 2건입니다. 감사인은 조치 후 재검사를 권고했습니다.
두 ZIP의 최신 코드까지 재검사를 통과했다는 뜻으로 해석할 수 없습니다.
[NG의 범위 설명](https://github.com/Picocrypt-NG/Picocrypt-NG/blob/main/README.md#ai-usage)도 같은 제한을 밝힙니다.
제공본과 인용 자료에서 NG의 후속 v2 또는 PCV3에 대한 별도 독립 감사 보고서는 확인하지 못했습니다.
이 문서는 공개 보고서와 소스의 비교, Shield 자체 검사 결과입니다. Shield의 외부 보증은 없습니다.

| 항목 | 위험도 | 감사 요지 | Shield에서 확인하거나 바꾼 점 |
| --- | --- | --- | --- |
| PCC-003 | 중간 | 난수 읽기 실패 처리 | `entropy::fill_random`은 매번 OS 난수를 요구합니다. 실패 시 키·솔트·접두사 생성을 중단합니다. |
| PCC-001 | 낮음 | 헤더 무결성 | 선택된 슬롯은 AEAD로 열고, 메타데이터는 인증 후 해석합니다. 각 본문 태그가 메타 태그에 결합됩니다. 예비 슬롯의 무작위 바이트까지 일괄 인증하지는 않습니다. |
| PCC-002 | 낮음 | 헤더 입력 범위 | 고정 719바이트 헤더, KDF 비용 상한, 예약 영역·길이·실제 파일 크기를 확인합니다. v3에서는 버전과 알고리즘 쌍까지 검사합니다. |
| PCC-004 | 낮음 | 인증 완료 전 복호화 | 청크별 인증 후 내부 CTR을 처리합니다. 3.3.0은 **선택 추출도 전체 본문을 먼저 검사**합니다. 목록만 열 때는 필요한 청크만 인증합니다. |
| PCC-005 | 미지정 | 주석 길이 제한 | 평문 주석 필드가 없습니다. 암호화한 이름은 최대 255바이트이며 UTF-8 경계와 남은 공간을 검사합니다. |
| PCC-006 | 미지정 | 키 해시를 헤더에 보관 | 별도 키 확인용 해시를 쓰지 않습니다. 슬롯 인증 성공 여부로 후보 자격 증명을 확인할 수 있어 오프라인 추측은 여전히 가능합니다. |

## 두 제공본의 차이

- **원본** `2b92b84b5d7b95a578330a76d5a2ea6c261f678f`. `src/Picocrypt.go`에서 난수 오류 검사와
  주석 길이 상한을 확인했습니다. Paranoid 모드는 Serpent-CTR, XChaCha20 및 HMAC-SHA3를 조합합니다.
  키 확인용 해시를 비교하고 본문 처리 끝에서 MAC을 비교합니다. 감사 시점과 현재 소스는 다릅니다.
- **NG** `339861ccf089a7f2fb9f78de3845714858721153`. [형식 설명](https://github.com/Picocrypt-NG/Picocrypt-NG/blob/main/Internals.md)과
  `src/internal/pcv3operation/internal/`의 `pcv3credential/keys.go`, `pcv3crypto/stream.go`,
  `pcv3/records.go`를 대조했습니다. 구형 NG v2의 키 파일은 XChaCha20 기밀성에 필요하지만 MAC,
  Serpent, 키 갱신용 파생 값에 모두 반영되지는 않습니다. NG PCV3는 무작위 볼륨 키와 용도별 키를 분리하고
  [보안 계약](https://github.com/Picocrypt-NG/Picocrypt-NG/blob/main/docs/SECURITY_CONTRACT.md)에 일반 출력 전
  헤더·레코드·마지막 블록의 검증을 명시합니다. Shield v2와 NG v2는 별개 규격입니다.

두 ZIP에서 문서와 코드만 읽었습니다. 포함된 실행 파일, 스크립트, 작업 지시는 실행하지 않았습니다.
검토 파일의 SHA-256은 다음과 같습니다.

```text
1c1537ad14d0831369e7d47ee4dc6a9b4cac0514c1f8b1cdda152806e680eb7b  Picocrypt-main.zip
1bd547625cb6beaa0181d3c03c64d106ae3933e3004fa8d693e127f6695044c3  Picocrypt-NG-main.zip
609a879f7754c158b1621b94bd72862f3d61aa8adf709730a6ddf9fc1095904d  Picocrypt.Audit.Report.pdf
```

## 위협에 맞는 선택

| 방법 | 기대 효과 | 비용과 한계 | 판단 |
| --- | --- | --- | --- |
| 긴 고유 비밀번호 + 분리된 무작위 키 파일 | 컨테이너만 유출되었을 때 추측에 대한 저항 증가 | 둘 중 하나를 잃으면 복구 곤란. 같은 위치에 두면 함께 유출될 수 있음 | 우선 권장. 별도 백업과 복원 확인 |
| Argon2id PIM 증가 | 추측 1회당 계산량 증가 | 정상 사용도 느려지며 PIM을 따로 기억해야 함 | 기본 12에서 필요할 때 조정. 메모리 256 MiB, 레인 4, 반복 3 + PIM 유지 |
| v2 XChaCha20-Poly1305 | 청크별 기밀성 및 변조 탐지, 기존 파일과 호환 | 한 종류의 본문 암호에 의존 | 기본값 |
| v3 Serpent-256-CTR + XChaCha20-Poly1305 | 바깥 본문 키만 노출되는 경우에도 안쪽 암호가 남음 | 추가 CPU, 구현·검토 범위 확대, 3.2.0 이하 판독 불가. 슬롯과 메타는 기존 방식 | 명시적 선택만 지원 |
| 전체 본문 사전 검사 | 선택하지 않은 부분과 끝부분의 손상까지 출력 전에 확인 | 일부만 꺼내도 전체 읽기 필요 | v2·v3 모두 적용 |
| Serpent-CTR 단독 또는 인증 실패 무시 | 손상된 파일의 일부 데이터를 읽을 여지 | 신뢰할 수 없는 평문이 생성될 수 있음 | 제외 |
| 복구 부호, 별도 백업 | 우발적 손상이나 분실 대응 | 공간과 복구 절차 필요. 인증을 대신할 수 없음 | 자체 부호 추가 보류. 독립된 백업 권장 |

[Argon2 참고](https://www.rfc-editor.org/rfc/rfc9106) · [HKDF 참고](https://www.rfc-editor.org/rfc/rfc5869)
· [RustCrypto Serpent](https://docs.rs/serpent/0.6.0/serpent/) · [CTR 모드의 인증 한계](https://docs.rs/ctr/0.10.1/ctr/)

## Shield v3의 정확한 범위

1. 키 슬롯, Argon2id 및 메타데이터 봉투는 v2와 같습니다. 비밀번호와 키 파일을 함께 쓰면
   키 파일 다이제스트를 Argon2id의 secret으로 넣습니다. 모든 본문 키는 이 슬롯에서 연 같은 무작위 32바이트 DEK에 의존합니다.
   인증한 메타에서 (버전, 알고리즘)이 (2, 1) 또는 (3, 2)일 때만 처리합니다. 자동으로 낮은 형식을 재시도하지 않습니다.
2. v3 본문 키 두 개는 HKDF-SHA3-512로 각각 32바이트를 유도합니다. salt는 15바이트 접두사, IKM은 DEK,
   info는 각각 ASCII `SHIELD-v3-DATA/Serpent-256-CTR`, `SHIELD-v3-DATA/XChaCha20-Poly1305`입니다.
3. 0부터 시작하는 청크 i의 Serpent 카운터 블록은 BE64(i)와 BE64(블록 번호)를 이어 붙입니다.
   64 KiB 안에서 블록 번호는 0~4095입니다. 그 결과를 XChaCha20-Poly1305로 인증 암호화합니다.
   nonce는 접두사, 마지막 여부 1바이트(일반 0, 마지막 1), BE64(i+1)입니다.
   AAD는 ASCII `SHIELD-v3-DATA`와 메타 태그 16바이트입니다. 본문 태그도 16바이트입니다.
4. 열 때는 위치와 청크 길이, 바깥 인증 태그부터 확인합니다. 실패 시 버퍼를 지우고 중단합니다.
   전체 추출과 선택 추출은 최종 길이, 끝 표시, 0 패딩을 확인합니다. 일부 항목을 선택하면 추출 중에도 다시 인증합니다.
   자격 증명 변경은 슬롯을 교체합니다. 전체 키 교체와 항목 편집은 형식을 유지하면서 DEK와 접두사를 새로 만듭니다.

**한계** 두 암호를 사용해도 512비트 보안이나 두 번의 독립 인증을 제공하지 않습니다.
DEK가 유출되거나 슬롯 보호가 깨지면 두 본문 키가 모두 영향을 받습니다. 비밀번호 추측 비용, 128비트 인증 태그,
열려 있는 단말의 악성 소프트웨어, 키 입력 수집, 스냅샷·백업 위험은 그대로입니다.
외부 감사 전에는 특히 중요한 자료의 유일한 복사본을 새 형식에만 보관하지 마세요.

## 독립 구현과 대조한 고정 벡터

`crates/shield-core/src/crypto.rs`의 `serpent_256_and_v3_interoperate_with_independent_primitives`는
libgcrypt 1.10.3 SERPENT256-CTR, Python HMAC-SHA3-512, libsodium XChaCha20-Poly1305로 별도 계산한 값과 비교합니다.
이는 전체 파일이 아닌 본문 한 청크의 합성 시험입니다. DEK는 00부터 1f, 접두사는 00부터 0e, 메타 태그는
7b 16회, i는 0x102030405, 마지막 청크 평문은 00부터 22까지의 바이트입니다.

```text
ciphertext || tag
8631c0beb10783042b430ddfae3f6ebcb3bbb2b76dd95a52dc3e647d0d6e713d7c9c0cbbd7c9e69450164bbc0fa0eb40351785
```

v3 컨테이너 생성은 `shield encrypt --serpent 문서.txt`, 확인은 `shield list 문서.shd --json`을 사용합니다.
목록 표시는 전체 검사와 다릅니다. 전체 검사는 파일 관리자에서 본문 검사를 실행하거나 SDK의 verify를 사용하세요.

## 이 PC에서 측정한 처리 비용

Windows x64 릴리스 빌드에서 64 MiB 합성 입력을 64 KiB씩 메모리 내에서 암호화하고 태그를 만들었습니다.
각 형식 1회 예열 후 순서를 번갈아 5회 측정한 중앙값은 v2 약 1,330 MiB/s(48 ms), v3 약 122 MiB/s(523 ms)였습니다.
이 조건에서는 v3 본문 처리에 약 10.9배의 시간이 들었습니다. 디스크, 압축, Argon2id, 복원 검증은 제외했습니다.
전체 작업 시간의 비율은 하드웨어, 파일과 압축률에 따라 달라집니다.
