# JQRL 보안 점검 결과와 사용 정책

이 문서는 PLAN.md 의 7단계(안정화 및 보안 점검) 결과이다. 무엇을 점검했고, 어떤 정책을 따르며, 무엇이 보장되지 않는지를 적는다.
JQRL 은 외부 감사를 받지 않았다. 이 문서의 내용은 소스 검토와 시험 결과이며, 운영 환경에서 쓰기 전에 직접 검토하기를 권한다.

## 1. 상수 시간성

자바에서는 JIT 컴파일러, 가비지 컬렉터, CPU 의 최적화가 실행 시간에 영향을 주므로 상수 시간을 언어 차원에서 **보장**할 수 없다.
JQRL 은 "비밀 값에 의존하는 분기와 배열 인덱스를 소스 코드에 두지 않는다"는 원칙을 따랐고, 그 원칙을 모든 코드에서 검토하였다.
실제 시간 측정(timing 분석)과 형식 검증은 하지 않았다.

| 구성요소 | 점검 결과 |
|---|---|
| `ConstantTime` | 마스크 연산(`eqMask`, `ltMask`, `select`)과 끝까지 비교하는 배열 비교만 쓴다. 키, 태그, 다이제스트 비교는 모두 이것을 쓴다. |
| `Hex`, `Base64Codec` | 문자 표를 조회하지 않고 산술 연산만으로 변환한다. |
| `KeccakF1600`, `KeccakSponge` | XOR, AND, NOT, 회전만 쓴다. 표 조회와 분기가 없다. |
| `AesEngine` | S-box 표를 쓰지 않는다. GF(2^8) 역원(`x^254`)을 64비트 정수로 8바이트씩 계산한다. 분기와 표 조회가 없다. 속도는 약 1.5 MiB/s 이다. |
| `GHash` | 표 없는 GF(2^128) 곱셈. 비트마다 마스크로 더할지 정한다. |
| `ChaCha20`, `Poly1305` | 덧셈, XOR, 회전과 26비트 조각 곱셈만 쓴다. |
| `AesGcm`, `ChaCha20Poly1305` | 태그는 상수 시간으로 비교하고, 맞을 때만 평문을 만든다. |
| `MlKem` | 모듈러 환원은 Barrett 방식(나눗셈 없음), 압축은 곱셈으로 한다. 계수 샘플링(CBD)은 비트 연산이다. 역캡슐화는 재암호화 결과 비교와 가짜 비밀 선택을 마스크로 한다. |
| `MlDsa` | 모듈러 환원과 `Decompose` 가 곱셈, 시프트, 마스크이다. 비밀 계수의 샘플링에서 `b % 5` 같은 나눗셈을 쓰지 않는다. |
| `SlhDsa` | 해시 호출로만 이루어진다. 비밀 시드는 `PRF` 입력으로만 쓰인다. |
| `JqrlKey` | `equals` 가 인코딩을 상수 시간으로 비교하고, 비밀키의 `hashCode` 는 비밀을 반영하지 않는다. |

### 비밀과 무관하게 분기하는 곳 (의도된 것)

* **거부 샘플링** : 행렬 `A` 를 공개 시드에서 만드는 과정(ML-KEM `SampleNTT`, ML-DSA `RejNTTPoly`)은 공개 데이터이므로 분기해도 된다.
  ML-DSA 의 비밀 계수 `s1`, `s2` 는 비밀 시드 `ρ'` 에서 거부 샘플링으로 만든다. 거부 횟수는 최종 계수 값과 독립이라서 FIPS 204 와 참조 구현이 모두 이렇게 한다.
* **ML-DSA 서명의 거부 반복** : 서명이 거부되어 다시 시도하는 횟수는 비밀과 무관하게 공개되는 것으로 설계되었다. (FIPS 204 의 규정)
* **SLH-DSA 의 인덱스** : 트리 번호, 잎 번호, FORS 인덱스, WOTS+ 체인 길이는 메시지 해시에서 나오며 서명에 그대로 드러나는 공개 값이다.
* **DER 해석, 입력 길이 검사, 파라미터 검사** : 공개 정보만 본다.
* **키 복호화 실패 판정** : 복호화는 태그 검사가 끝난 뒤에만 평문을 만들므로 어느 단계에서 실패했는지 호출자가 구분할 수 없다.

### 한계

* JVM 의 JIT 가 분기 없는 코드를 분기 있는 기계어로 바꿀 수 있다. (예 : 조건부 이동 대신 점프)
* 큰 정수 곱셈이나 시프트가 일부 CPU 에서 피연산자에 따라 시간이 달라질 수 있다. 자바 6 의 JIT 에서는 확인하지 않았다.
* 캐시, 분기 예측, 메모리 압축 같은 하드웨어 부채널은 소프트웨어 수준에서 막을 수 없다.

## 2. 민감 데이터 소거

비밀 값을 담은 중간 배열은 쓰고 나면 `Zeroizer.wipe` 로 0 으로 덮는다. 점검한 범위는 다음과 같다.

| 대상 | 정책 |
|---|---|
| `AesEngine`, `AesGcm` | 라운드 키, 해시 키 H, 카운터, 키 스트림, 태그 임시 값을 지운다. `AesEngine.destroy()` 가 라운드 키를 지운다. |
| `ChaCha20`, `Poly1305`, `ChaCha20Poly1305` | 상태 배열, 키 스트림 블록, 일회용 키, Poly1305 의 `r`, `s`, 누적값을 지운다. |
| `Hmac`, `Hkdf`, `Pbkdf2` | `ipad`, `opad`, 중간 PRK, `T(i)`, `U` 를 지운다. 문자 배열 패스워드는 UTF-8 로 바꾼 바이트를 지운다. (인자로 받은 `char[]` 는 호출한 쪽이 지운다.) |
| `MlKem` | 시드(`d`, `z`, `m`), 해시 입력, `σ`, `r`, `s`, `e`, `y`, `e1`, `e2`, 복호화한 메시지, 키와 `K̄` 를 지운다. |
| `MlDsa` | `ξ`, `ρ'`, `K`, `s1`, `s2`, `t0`, 마스킹 `y`, 응답 `z`, `cs2`, `ct0` 등을 지운다. |
| `SlhDsa` | `SK.seed`, `SK.prf`, WOTS+ 와 FORS 의 비밀 값과 체인 중간값을 지운다. |
| 암호기, 서명기의 입력 버퍼 | `SecureBuffer` 로 모으고 `doFinal`, `sign`, `verify` 뒤에 지운다. |
| `AeadCipherCore` | 직전 암호화의 키는 보관하지 않고 (키, nonce) 의 해시 지문만 남긴다. nonce 재사용을 막기 위해서이다. |
| 키 객체 | 개인키와 비밀키는 `destroy()` 로 보관한 복사본(인코딩, 시드)을 지운다. 소거된 키의 `getEncoded()` 등은 `IllegalStateException` 이다. |
| 키 객체의 `toString()` | 알고리즘, 형식, 길이만 보인다. 개인키와 비밀키의 `hashCode()` 는 비밀을 반영하지 않는다. |

### 한계 (자바의 특성)

* `getEncoded()`, `getDecapsulationKey()`, `getExpandedKey()`, `getRawKey()` 는 복사본을 돌려준다. 받은 쪽이 쓴 뒤 지워야 한다.
* JVM 은 가비지 컬렉션 과정에서 배열을 옮기며 이전 위치의 복사본을 남길 수 있다. 스왑이나 힙 덤프에 비밀이 남을 수 있다.
* `String` 은 지울 수 없다. 패스워드는 `char[]` 로 받아 쓴다. 키를 16진수나 Base64 문자열로 바꾸면 그 문자열은 지울 수 없다.
* 직렬화(`Serializable`)하면 개인키와 비밀키의 내용이 스트림에 기록된다. 권장하지 않는다.
* JDK 의 `MessageDigest`(SHA-256/512)와 `SecureRandom` 의 내부 상태는 JQRL 이 지울 수 없다.

## 3. 예외 메시지

예외 메시지에는 키, 시드, 평문, 암호문, 태그 값을 넣지 않는다. 길이, 알고리즘 이름, OID, 파라미터 셋 이름처럼 공개 정보만 넣는다.

* 인증 실패(`TagMismatchException`)는 원인(변조, 잘못된 키, 잘못된 nonce, 잘못된 추가 인증 데이터, 짧은 입력)을 구분하지 않는다.
* 하이브리드 복호화는 형식 오류, 개인키 불일치, 변조를 모두 같은 예외로 알린다.
* ML-KEM 은 변조된 암호문에서 예외 대신 가짜 비밀을 돌려준다. (암묵적 거부) 이후의 AEAD 인증이 변조를 잡는다.
* 16진수와 Base64 해석 오류는 입력 내용을 메시지에 넣지 않는다. 길이만 알린다.
* PEM 의 라벨 불일치 같은 메시지는 입력 파일의 공개 머리말 문자열을 보여 준다. (비밀이 아니다.)

## 4. 스레드 안전성 정책

* **상태 없는 정적 메소드와 객체는 여러 스레드가 함께 써도 된다.** `Bytes`, `Hex`, `Base64Codec`, `ConstantTime`, `Zeroizer`, `Der`, `Oid`, `Pem`, `MlKem`, `MlDsa`, `SlhDsa`,
  `PreHash`, `AesGcm`, `ChaCha20Poly1305`, `Hkdf`, `Pbkdf2`, `SymmetricKeys`, `HybridEncryption`, `CipherFactory`
* **상태를 가진 엔진 객체는 스레드에 안전하지 않다.** 스레드마다 따로 만든다. `KeccakDigest`, `KeccakSponge`, `Shake`, `Hmac`, `AesEngine`, `JqrlCipher`, `CipherCore` 구현체,
  `CoreCipherSpi` 와 하위 클래스, `MlDsaSignature`, `SlhDsaSignature` 등 `Signature`, `Cipher`, `KeyPairGenerator` SPI 객체(자바 표준 API 객체와 같은 규칙)
* **키 객체는 불변이다.** 만든 뒤에 내용이 바뀌지 않으며 여러 스레드가 읽어도 된다. 예외는 `destroy()` 이다. (동기화되어 있고, 소거 뒤에는 읽을 수 없다.)
* `JqrlKem.Encapsulator`, `JqrlKem.Decapsulator` 는 키만 가지고 있어서 여러 스레드가 함께 써도 된다. (`SecureRandom` 은 스레드에 안전하다.)
* `JqrlProvider` 는 자바 보안 시스템의 규칙을 따른다. `install()` 은 동기화되어 있다.

## 5. Provider 경유 `Cipher` 동작 확인

`MessageDigest`, `Signature`, `KeyPairGenerator`, `KeyFactory` 는 서명되지 않은 Provider 도 모든 JVM 에서 쓸 수 있다.
`Cipher` 는 JVM 에 따라 다르다. (HJOW-Athlon 에서 확인한 결과)

| JVM | `Cipher.getInstance("AES_256/GCM/NoPadding", "JQRL")` | 결과 |
|---|---|---|
| Oracle JDK 1.6.0_45 | `SecurityException: JCE cannot authenticate the provider JQRL` | 쓸 수 없다. `JqrlCipher` 를 쓴다. |
| Oracle JDK 1.7.0_80 | `SecurityException: JCE cannot authenticate the provider JQRL` | 쓸 수 없다. `JqrlCipher` 를 쓴다. (`MessageDigest`, `Signature`, `KeyPairGenerator`, `JqrlCipher` 는 동작을 확인하였다.) |
| Oracle JDK 1.8.0_202 | `SecurityException: JCE cannot authenticate the provider JQRL` | 쓸 수 없다. `JqrlCipher` 를 쓴다. |
| Azul Zulu (OpenJDK) 25 | 동작함 | 왕복, 키 감싸기, 하이브리드 암호화 모두 통과 |

* Oracle JDK 는 `javax.crypto` 엔진(`Cipher`, `Mac`, `KeyGenerator` 등)의 Provider 가 Oracle 의 코드서명 인증서로 서명되어 있기를 요구한다.
  Oracle JCE 코드서명 인증서는 얻는 절차와 라이선스 확인이 필요해서 보류하였다. (PLAN.md 9절)
* OpenJDK 계열은 이 검사를 하지 않으므로 JQRL Provider 의 `Cipher` 를 그대로 쓸 수 있다.
* **어느 JVM 에서나 되는 방법**은 `JqrlCipher` 파사드이다. 같은 엔진을 쓰고 메소드 구성이 `Cipher` 와 같다.
* `Mac` 은 Provider 에 등록하지 않았다. `Hmac` 클래스를 직접 쓴다.

## 6. 금지 사항 점검

`PolicyTest` 가 컴파일된 모든 클래스 파일을 검사한다. (Maven 의 시험 단계에서 항상 실행)

* 모든 클래스 파일의 버전이 50(자바 6)이다.
* `com.sun.*`, `sun.misc.*`, `org.springframework.*`, 자바 7 이상의 API(`java.util.Objects`, `java.util.Base64`, `StandardCharsets`, `java.nio.file`, `java.util.function`,
  `java.util.stream`, `java.lang.invoke`)를 참조하지 않는다.
* 소스는 JDK 6 의 `javac`(`-source 1.6 -target 1.6`)로 컴파일된다. 자바 7 이상의 API 나 문법을 쓰면 컴파일이 실패한다.
* 외부 런타임 의존성이 없다. `pom.xml` 의 의존성은 시험용 JUnit 4.13.2(`test` 범위)뿐이며 배포 JAR 에 들어가지 않는다.
* 자바 7 이상에만 있는 클래스(`GCMParameterSpec`, `Cipher.updateAAD`, `javax.crypto.KEM` 등)는 리플렉션으로만 다루며, 없는 JDK 에서는 해당 기능만 빠진다.

## 7. 사용할 때 지킬 점

* **nonce 는 절대 재사용하지 않는다.** `JqrlCipher` 는 같은 키와 nonce 의 재암호화를 막지만, `AesGcm`, `ChaCha20Poly1305` 를 직접 쓰면 호출자가 책임진다.
  무작위 12바이트 nonce 는 한 키로 2^32 번 이하만 쓴다.
* 큰 데이터에는 `ChaCha20-Poly1305` 를 권장한다. 이 라이브러리의 AES-256-GCM 은 상수 시간을 위해 표를 쓰지 않아서 약 1.5 MiB/s 로 느리다.
* `SecureRandom` 은 JVM 이 제공하는 것을 그대로 쓴다. 엔트로피가 부족한 환경(가상 머신 초기 부팅 등)에서는 키를 만들기 전에 확인한다.
* 공유 비밀(`JqrlKem` 의 결과)을 그대로 대칭 키로 쓰지 말고 `Hkdf` 같은 KDF 를 거친다. 하이브리드 암호화(`HybridEncryption`)는 이미 그렇게 한다.
* ML-DSA 와 SLH-DSA 는 기본이 hedged 방식이다. 결정적 서명은 시험 벡터 확인처럼 꼭 필요할 때만 쓴다.
* SLH-DSA 의 작은 서명(s) 셋은 서명 생성이 느리다. (순수 자바로 수 초) 서버에서 많이 서명해야 하면 빠른 서명(f) 셋을 쓴다.
* 개인키 파일을 보관할 때는 운영체제의 접근 권한과 암호화 저장소를 쓴다. 이 라이브러리는 키 저장소 암호화를 제공하지 않는다.
  패스워드로 키를 감싸려면 `Pbkdf2`(반복 21만 회 이상 권장)로 유도한 키와 `AesGcm` 또는 `ChaCha20Poly1305` 를 쓴다.

## 8. 알려진 제한

* 외부 감사와 형식 검증을 받지 않았다.
* 시간과 전력 측정 기반 부채널 시험을 하지 않았다.
* 스트리밍 AEAD 를 지원하지 않는다. 입력 전체를 메모리에 모았다가 한 번에 처리한다.
* SLH-DSA 의 개인키 PKCS#8 형식은 JDK 에 구현이 없어서 다른 구현과 교차 검증하지 못했다. ML-KEM, ML-DSA 의 키 인코딩은 JDK 25 와 바이트 단위로 같음을 확인하였다.
* FN-DSA(Falcon), HQC, 고전 암호와의 결합 KEM 은 아직 없다. (PLAN.md 8절)
