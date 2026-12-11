# JQRL 진행 계획 (PLAN)

Java - Quantum Resistance Library : 자바 6 이상에서 사용할 수 있는 양자 내성 암호 라이브러리

* 작성일 : 2026-12-08
* 체크 규칙 : 완료한 항목은 `- [x]` 로 바꾸고, 상세 내용과 인수인계 사항은 HISTORY.md 에 적는다.
* 9절 "결정 사항"은 2026-12-08 에 사용자가 확정하였다. 보류 항목은 결정되면 해당 절에 결과를 적는다.
* 특정 PC 에만 해당하는 내용(설치 경로, `JAVA_HOME`, 로컬 Maven 저장소 등)은 이 문서에 적지 않는다.
  * 그런 내용은 HISTORY.md 에 PC 이름과 함께 "○○ 한정"으로 표시해 적는다.

---

## 1. 목표

| 구분 | 제공 기능 | 양자 내성 근거 |
|---|---|---|
| 단방향 (해시) | SHA3-224/256/384/512, SHAKE128/256 (FIPS 202) | 그로버 알고리즘으로도 보안 강도가 절반으로만 줄어듦. 384비트 이상 출력 권장 |
| 양방향 (대칭) | AES-256-GCM, ChaCha20-Poly1305 (RFC 8439) | 256비트 키는 그로버 공격 후에도 128비트 강도 유지 |
| 비대칭 - 키 캡슐화 / 암호화 | ML-KEM-512/768/1024 (FIPS 203) + 대칭 암호를 결합한 하이브리드 암호화 | NIST 표준 격자 기반 KEM |
| 비대칭 - 전자서명 | ML-DSA-44/65/87 (FIPS 204), SLH-DSA (FIPS 205) | NIST 표준 격자 기반 서명, 해시 기반 서명 |

* 결과물은 외부 런타임 의존성이 없는 단일 JAR 이다.
* 사용법은 자바 표준 API(`MessageDigest`, `Signature`, `KeyPairGenerator`, `KeyFactory`, `Cipher`)와 같은 방식을 우선으로 한다.

## 2. 제약 사항 (AGENTS.md 와 현재 환경 확인 결과)

### 2.1 AGENTS.md 의 요구 사항
* 자바 6 이상에서 동작해야 한다. 컴파일 대상은 1.6 이다.
* `com.sun.*` 패키지는 쓰지 않는다. 스프링 프레임워크도 쓰지 않는다. 외부 의존성은 최소화한다.
* 문서와 주석은 한국어, 문자셋은 UTF-8 로 한다.
* 모든 클래스, 메소드, 필드, 상수, 생성자에 사용법 중심의 javadoc 을 단다.

### 2.2 자바 6 언어 및 API 제약 (구현 시 주의)
* 사용 불가 문법 : try-with-resources, 다이아몬드 `<>`, 멀티 catch, 문자열 switch, 람다, 숫자 리터럴의 `_` 와 `0b`.
* 사용 불가 API : `java.util.Base64`, `java.util.Objects`, `StandardCharsets`, `Integer.toUnsignedLong` 등 7 이상에서 추가된 API.
  * 대체 수단 : 자체 유틸 작성, `Charset.forName("UTF-8")` 사용.
* JDK 6 의 SunJCE 에는 AES-GCM 이 없다. 기본 정책(제한 정책)에서는 AES 키가 128비트로 제한된다.
  * 따라서 AES-256-GCM 은 순수 자바로 직접 구현한다.
* 환경 관련 전제
  * AGENTS.md 가 지정한 JDK 1.6.0_45 는 Oracle JDK 이다. 따라서 JCE Provider 서명 검증이 적용된다. (2.3절)
  * JCE 무제한 강도 정책 파일의 설치 여부는 PC 마다 다르다. 라이브러리는 기본 정책(제한 정책)을 전제로 한다.
  * 플랫폼 기본 인코딩도 PC 마다 다르다. 예를 들어 한국어 Windows 는 MS949 이다. 그래서 pom 에 UTF-8 을 명시한다.

### 2.3 JCA/JCE 호환에서 반드시 고려할 점 (핵심 설계 판단)
* `MessageDigest`, `Signature`, `KeyPairGenerator`, `KeyFactory`, `SecureRandom` 는 `java.security` 엔진이다. 서명하지 않은 Provider 도 모든 JVM 에서 등록하고 쓸 수 있다.
  * 해시와 전자서명, 키 생성은 Provider 방식으로 완전히 호환시킨다.
* `Cipher`, `Mac`, `KeyGenerator`, `KeyAgreement`, `SecretKeyFactory` 는 `javax.crypto` 엔진이다.
  * Oracle JDK 에서는 Oracle 이 발급한 JCE 코드서명 인증서로 서명한 JAR 만 Provider 로 쓸 수 있다.
  * OpenJDK 계열은 이 검증을 하지 않는다. JVM 별 실제 동작은 구현 단계에서 확인한다.
  * 대응 방안
    1. `CipherSpi` 구현체를 만들고 Provider 에 등록한다. 서명이 필요 없는 JVM 이나 서명된 배포본에서 쓴다.
    2. `javax.crypto.Cipher` 와 같은 메소드 구성(`getInstance`, `init`, `update`, `doFinal`, `wrap`, `unwrap`)을 가진 자체 파사드 `JqrlCipher` 를 만든다. 서명 없이 어디서나 쓸 수 있다.
    3. 두 경로는 같은 내부 엔진을 공유한다.
  * Oracle JCE 코드서명 인증서 확보는 라이선스 조사가 필요하여 보류한다. 확보 전까지 Oracle JDK 에서는 `JqrlCipher` 파사드가 `Cipher` 호환의 주 경로이다.
* 표준 `javax.crypto.KEM` 은 Java 21 이상에만 있다. 따라서 같은 모양(Encapsulator / Decapsulator)의 자체 KEM API 를 만든다. 이렇게 하면 나중에 표준 API 로 쉽게 옮길 수 있다.
* JDK 24 이상에는 ML-KEM 과 ML-DSA 가 내장되어 있다. 알고리즘 이름("ML-KEM-768", "ML-DSA-65" 등)과 키 인코딩(X.509 / PKCS#8)을 JDK 와 맞추어 상호 호환되게 한다.

## 3. 프로젝트 구조 (안)

기본 패키지 : `org.duckdns.hjow.jqrl` (확정)

```
src/main/java/org/duckdns/hjow/jqrl/
  Jqrl.java                  간편 사용 파사드, 버전 정보
  provider/                  JqrlProvider (JCA Provider 등록)
  util/                      바이트 처리, Hex/Base64, 상수 시간 비교, 메모리 소거
  key/                       키 클래스 공통 규약 (JqrlKey, JqrlPublicKey, JqrlPrivateKey, JqrlSecretKey)
  asn1/                      최소 DER 인코더/디코더 (X.509 SubjectPublicKeyInfo, PKCS#8)
  digest/                    Keccak 순열, SHA-3, SHAKE, MessageDigestSpi 구현, HMAC, HKDF
  symmetric/                 AES 엔진, GCM, ChaCha20-Poly1305, 키 생성 유틸
  cipher/                    JqrlCipher 파사드, CipherCore 엔진 인터페이스, CoreCipherSpi 어댑터, 대칭 암호 SPI
  kem/                       ML-KEM 엔진(MlKem), 파라미터 셋, 키, KeyPairGenerator/KeyFactory SPI, KEM API(JqrlKem)
  hybrid/                    KEM 과 대칭 AEAD 를 결합한 비대칭 암호화 (CipherCore 구현)
  sign/mldsa/                ML-DSA 엔진(MlDsa), 파라미터 셋, 키, SignatureSpi, KeyPairGenerator/KeyFactory SPI
  sign/                      서명 공통 (PreHash : 서명 대상 M' 형식과 사전 해시)
  sign/slhdsa/               SLH-DSA 엔진(SlhDsa), 파라미터 셋 12종, 키, SignatureSpi, KeyPairGenerator/KeyFactory SPI
  spec/                      ParameterSpec, KeySpec (AEAD 파라미터, ML-KEM/ML-DSA 파라미터, 서명 context 문자열 등)
src/test/java/...            단위 테스트, KAT(Known Answer Test) 테스트
src/test/resources/...       NIST 테스트 벡터
docs/HYBRID_FORMAT.md        하이브리드 암호문 형식 명세
```

## 4. 단계별 작업

각 단계는 다음 조건을 모두 만족해야 완료로 본다.
* JDK 6 로 컴파일된다. (`compile-jdk6` 프로파일)
* JDK 6 / 8 / 25 에서 테스트가 통과한다. (`test-jdk6` / `test-jdk8` / `test-jdk25` 프로파일)
  * 기본 빌드는 Maven 을 구동한 JDK 하나만 쓴다. 위 확인은 프로젝트 관리자가 프로파일로 한다. 모든 개발자에게 요구하지 않는다.
* javadoc 이 빠짐없이 작성되어 있다.
* PLAN.md 와 HISTORY.md 가 갱신되어 있다.

### 0단계 : 계획 및 빌드 기반 정비 (버전 0.0.x)
- [x] AGENTS.md 분석 및 진행 계획(PLAN.md) 작성
- [x] 2.3절 설계 판단과 9절 결정 항목 사용자 확인
- [x] 소스 폴더 구조 정리
  * 기존 pom 은 `sourceDirectory` 를 `src` 로 지정하였다. Eclipse `.classpath` 는 `src` 와 `src/main/java` 를 중첩 등록하였다.
  * Maven 표준 구조(`src/main/java`, `src/main/resources`, `src/test/java`, `src/test/resources`)로 통일하고, `.classpath` 도 맞추었다.
  * Eclipse 프로젝트 인코딩을 UTF-8 로 지정하였다. (`.settings/org.eclipse.core.resources.prefs`)
- [x] pom.xml 정비
  * `project.build.sourceEncoding`, `project.reporting.outputEncoding`, `propertiesEncoding` 을 UTF-8 로 지정하였다.
  * 컴파일은 JDK 6 의 `javac` 를 fork 하여 수행한다. 자바 7 API 를 쓰면 컴파일이 실패하는 것을 확인하였다.
  * JDK 경로는 property(`jdk6.home`, `jdk8.home`, `jdk25.home`)로 두었다. `-D` 옵션이나 settings.xml 로 바꿀 수 있다.
  * (2026-12-08 변경) pom 에서 JDK 절대경로를 없앴다.
    * 기본 빌드는 Maven 을 구동한 JDK 하나로 `-source/-target 1.6` 컴파일, 테스트, javadoc 검사를 한다.
    * JDK 6 컴파일과 다른 JDK 테스트는 선택 프로파일(`compile-jdk6`, `test-jdk6/8/25`)로 한다. 경로는 개발자가 지정한다.
  * 라이선스 정보를 추가하였다. 배포 JAR 의 `META-INF` 에 LICENSE 와 NOTICE 를 포함한다.
  * 버전 리소스(`jqrl.properties`)에 Maven 필터링으로 프로젝트 버전을 채운다. `Jqrl.getVersion()` 이 이 값을 읽는다.
- [x] 테스트 환경 구성
  * JUnit 4.13.2 를 test 범위로만 사용한다.
  * Surefire 2.22.2 의 `jvm` 설정으로 테스트 JDK 를 고른다. 기본은 Maven 을 구동한 JDK 이다. (처음에는 JDK 6 이었다.)
    * `-P test-jdk6`, `-P test-jdk8`, `-P test-jdk25`, 또는 `-Dtest.jdk.home` 으로 바꿀 수 있다.
  * `RuntimeEnvironmentTest` 가 실제 실행 JDK 를 검증한다. JDK 6 / 8 / 25 에서 모두 통과하였다. 검증 상세는 HISTORY.md 에 있다.
- [x] javadoc 설정
  * 누락 검사는 verify 단계에서 Maven 을 구동한 JDK(8)의 `javac -Xdoclint:all/private -Werror` 로 main 과 test 소스를 검사한다(antrun).
  * JDK 8 javadoc 도구의 doclint 는 주석 자체가 없는 경우를 잡지 못한다. 그래서 javac 를 사용한다.
  * API 문서 생성은 `mvn javadoc:javadoc` 으로 한다. JDK 8 javadoc 을 쓰고 UTF-8 로 지정하였다.
- [x] 빌드 및 테스트 실행 방법을 README.md 에 기록
- [x] Apache License 2.0 적용 (LICENSE, NOTICE, 소스 파일 헤더)

### 1단계 : 공통 기반 (0.1.0 의 일부)
- [x] `util` : 바이트 배열 처리, 리틀/빅 엔디언 변환, Hex 와 Base64 인코딩/디코딩
  * `Bytes`, `Hex`, `Base64Codec`. Hex 와 Base64 는 표 조회 없이 산술 연산만으로 변환한다.
- [x] `util` : 상수 시간 비교와 선택(constant-time compare/select), 민감 데이터 소거 유틸
  * `ConstantTime`, `Zeroizer`
- [x] `asn1` : 최소 DER 인코더/디코더 (SEQUENCE, INTEGER, OCTET STRING, BIT STRING, OID, NULL, 문맥 태그)
  * `Der`(생성), `DerReader`/`DerValue`(엄격한 DER 해석), `Oid`, `Asn1Exception`
- [x] `asn1` : X.509 SubjectPublicKeyInfo 와 PKCS#8 PrivateKeyInfo 의 생성 및 해석, PEM 입출력
  * `AlgorithmIdentifier`, `SubjectPublicKeyInfo`, `PrivateKeyInfo`, `Pem`
  * JDK 의 RSA / EC 키 인코딩을 해석하고 다시 만들어 원본과 바이트 단위로 같음을 테스트로 확인하였다.
- [x] `provider` : `JqrlProvider` 골격과 등록 방법
  * 등록 방법은 `Security.addProvider` 와 `java.security` 파일 두 가지이다. (`JqrlProvider.install()` 제공)
  * Provider 이름은 "JQRL" 로 한다.
- [x] 키 클래스 공통 규약 (`key` 패키지)
  * `java.security.Key` 계열을 구현하고 `serialVersionUID` 를 둔다.
  * 비밀키는 `javax.security.auth.Destroyable` 을 구현해 소거할 수 있게 한다.

### 2단계 : 단방향 암호화 - 해시 (0.1.0)
- [x] Keccak-f[1600] 순열과 스펀지 구조 구현
- [x] SHA3-224/256/384/512 를 `MessageDigestSpi` 로 구현
- [x] SHAKE128/256 구현
  * 기본 출력 길이(256/512비트)는 `MessageDigest` 로 제공한다.
  * 임의 길이 출력(XOF)은 자체 API 로 제공한다.
  * `KeccakDigest.Shake128` (이름 `SHAKE128-256`), `Shake256` (`SHAKE256-512`), XOF 는 `Shake`.
- [x] `JqrlProvider` 에 등록. 별칭과 OID 를 포함한다.
  * 사용 예 : `MessageDigest.getInstance("SHA3-256", "JQRL")`
  * 이름, `SHAKE128`/`SHAKE256` 별칭, OID(`2.16.840.1.101.3.4.2.7` ~ `.12`, `OID.` 접두사 포함)로 찾을 수 있다.
- [x] HMAC-SHA3, HKDF (RFC 5869, SHA-3 / SHA-2)
  * `Mac` 은 JCE 서명 대상이다. 따라서 자체 API 를 우선 제공하고, Provider 등록은 선택으로 한다.
  * `Hmac`, `Hkdf` 를 자체 API 로 제공하였다. `Mac` 엔진으로는 등록하지 않았다. (선택 사항)
  * `Hmac` 은 SHA3-224/256/384/512, SHA-1, SHA-224/256/384/512 를 지원한다. SHA-2 는 JDK 내장 `MessageDigest` 를 쓴다.
- [x] KAT 테스트 : NIST CAVP/ACVP SHA-3, SHAKE 벡터와 FIPS 202 예제
  * NIST 벡터 파일은 넣지 않았다. FIPS 202 예제 메시지(빈 값, `abc`, 56바이트, 100만 개의 `a`), 율 경계 길이, 400바이트 XOF 출력, RFC 4231 / RFC 5869 벡터를 쓴다.
  * 기대값은 파이썬 `hashlib`, `hmac` 으로 만들었다. JDK 25 의 내장 구현과도 무작위 입력으로 비교한다.
- [x] Java 9 이상의 내장 SHA3 결과와 비교하는 테스트 (JDK 25 프로파일)
  * SHA-3 6종(JDK 9 이상)과 HMAC-SHA3(JDK 16 이상)을 비교한다. 내장되지 않은 JDK 에서는 건너뛴다.

### 3단계 : 양방향 암호화 - 대칭 (0.2.0)
- [x] 순수 자바 AES-256 블록 암호 구현
  * T-table 과 S-box 표를 쓰지 않는다. S-box 를 GF(2^8) 역원(x^254) 계산과 아핀 변환으로 직접 만든다. 64비트 정수 하나에 8바이트를 담아 한꺼번에 처리하며 분기가 없다.
  * 암호화 방향만 구현하였다. (GCM 에는 필요 없다.) 키 길이 128/192/256 을 받지만 GCM 은 256 만 쓴다.
  * 속도는 약 2 MiB/s 이다. 표를 쓰는 구현보다 느린 대신 상수 시간이다. (HISTORY.md 참고)
- [x] GCM 모드 (NIST SP 800-38D) 구현. AEAD 로 추가 인증 데이터(AAD)를 지원한다.
  * `AesGcm`, `GHash`(표 없는 GF(2^128) 곱셈). nonce 는 1바이트 이상, 태그는 12~16바이트를 지원한다.
- [x] ChaCha20-Poly1305 (RFC 8439) 구현
  * 순수 정수 연산(덧셈, XOR, 회전)으로 이루어져 자바에서도 상수 시간 구현이 쉽다.
  * `ChaCha20`, `Poly1305`(26비트 조각), `ChaCha20Poly1305`. 공통 인터페이스는 `Aead`, 인증 실패는 `TagMismatchException`(`BadPaddingException` 의 하위 클래스).
- [x] 대칭 키 생성 유틸 (`SecureRandom` 사용)
  * `SymmetricKeys` : AES 키(알고리즘 이름 `AES`), ChaCha20 키(`ChaCha20`), 난수 바이트
- [x] `CipherSpi` 구현과 Provider 등록
  * 대상은 "AES/GCM/NoPadding"(256비트 키 전용 경로)과 "ChaCha20-Poly1305" 이다. 등록 이름은 `AES_256/GCM/NoPadding`, `AES/GCM/NoPadding`, `ChaCha20-Poly1305` 이다.
  * `CoreCipherSpi` 가 `CipherCore` 엔진을 `CipherSpi` 로 연결한다. nonce 재사용(같은 키와 nonce 로 재암호화)을 막는다.
  * Oracle JDK 6 / 8 에서는 `Cipher.getInstance("...", provider)` 가 `JCE cannot authenticate the provider JQRL` 로 거부되는 것을 확인하였다. JDK 25 에서는 동작한다.
- [x] `JqrlCipher` 파사드에 대칭 알고리즘 연결
  * `JqrlCipher`(`cipher` 패키지)는 `Cipher` 와 같은 메소드 구성이다. `init`, `updateAAD`, `update`, `doFinal`, `getIV`, `wrap`, `unwrap` 을 제공한다.
- [x] (선택) 패스워드 기반 키 유도 (PBKDF2-HMAC-SHA-512 또는 SHA3)
  * `digest.Pbkdf2` : 내부 함수는 `Hmac` 이므로 SHA-1/2/3 모두 쓸 수 있다.
- [x] KAT 테스트 : NIST CAVP AES, GCM 벡터, RFC 8439 벡터
  * FIPS 197 부록 B, C, NIST GCM 시험 벡터 13, 14, 16, RFC 8439 의 2.3.2, 2.5.2, 2.8.2, RFC 6070 / 7914, S-box 256개 전체 독립 계산 비교
- [x] 교차 검증
  * JDK 8 이상 내장 AES-GCM 과 비교한다.
  * JDK 25 내장 ChaCha20-Poly1305 와 비교한다. 이 알고리즘은 JDK 11 부터 내장되어 있다.
  * 무작위 입력으로 비교한다. 내장되지 않은 JDK 에서는 건너뛴다. JDK 25 에서는 모두 일치하였다.

### 4단계 : 비대칭 - ML-KEM 과 하이브리드 암호화 (0.3.0)
- [x] ML-KEM 핵심 연산 구현 (FIPS 203)
  * NTT 와 역 NTT, 다항식 연산, 압축/복원, 바이트 인코딩, CBD 샘플링, 행렬 A 생성
  * `MlKem`. 모듈러 연산은 Barrett 방식(나눗셈 없음)이고 압축도 곱셈으로 계산한다. 비밀 값에 의존하는 분기와 배열 인덱스가 없다. (거부 샘플링은 공개 시드에만 쓴다.)
- [x] K-PKE 와 ML-KEM 의 KeyGen / Encaps / Decaps 구현
  * 내부 결정적 함수(`generateKeyPairFromSeed`, `encapsulateInternal`)는 KAT 용으로 분리하였다.
- [x] 입력 검증 구현
  * 캡슐화 키의 모듈러 검사를 한다.
  * 복호화 키의 해시 검사를 한다.
  * Decaps 실패 시 암묵적 거부(implicit rejection)를 정확히 따른다. 재암호화 비교와 선택은 상수 시간이다.
- [x] 파라미터 셋 ML-KEM-512 / 768 / 1024 를 지원한다. 기본값은 768 이다.
  * `MlKemParameterSet`(enum). 범용 `ML-KEM` 생성기는 기본 768 이다.
- [x] `KeyPairGenerator`, `KeyFactory` SPI 와 Provider 등록 (X.509 / PKCS#8 인코딩)
  * OID : 2.16.840.1.101.3.4.4.1 ~ 3. JDK 25 가 같은 OID 와 X.509 공개키 인코딩을 쓰는 것을 확인하였다. (NIST CSOR 웹 확인은 하지 못함)
  * 개인키는 IETF LAMPS 규격의 세 형식(seed / expandedKey / both)을 모두 읽는다. `getEncoded()` 는 expandedKey 형식이다.
    JDK 25 가 expandedKey 형식만 읽기 때문이다. seed 와 both 형식은 `encodeSeedForm()`, `encodeBothForm()` 으로 낸다.
  * `MlKemPublicKey`, `MlKemPrivateKey`, `MlKemKeyPairGenerator`(이름 `ML-KEM`, `ML-KEM-512/768/1024`), `MlKemKeyFactory`
- [x] 자체 KEM API (`encapsulate` / `decapsulate`). Java 21 `javax.crypto.KEM` 과 같은 모양으로 만든다.
  * `JqrlKem` (`Encapsulator`, `Decapsulator`, `Encapsulated`, `DecapsulateException`). 다른 구현의 ML-KEM 키(X.509 / PKCS#8)도 받는다.
- [x] 하이브리드 비대칭 암호화 설계 및 구현
  * 구조 : ML-KEM 캡슐화 → 공유 비밀 → KDF → AES-256-GCM 으로 데이터 암호화
  * 암호문 형식은 헤더 4바이트(버전, KEM 번호, AEAD 번호, 예약), KEM 암호문, AEAD 암호문과 태그이다. nonce 는 공유 비밀에서 유도하므로 싣지 않는다.
    형식과 유도 과정은 `docs/HYBRID_FORMAT.md` 에 있다. 구현은 `HybridEncryption`(정적 API), `HybridCipherCore`, `HybridCipherSpi`.
  * `CipherSpi` 로 Provider 에 등록한다. ENCRYPT/DECRYPT, WRAP/UNWRAP 모드를 지원한다.
  * JDK 의 `Cipher.getInstance` 는 변환 이름이 1개 또는 3개 요소여야 한다. 그래서 Provider 에는 `ML-KEM-768/AES-256-GCM/NoPadding` 으로 등록하였다.
  * `JqrlCipher` 파사드에도 연결한다.
  * 사용 예 : `JqrlCipher.getInstance("ML-KEM-768/AES-256-GCM")` 와 같은 형태. (`/NoPadding` 을 붙여도 된다.)
- [x] KAT 테스트 : NIST ACVP ML-KEM keyGen / encapDecap 벡터
  * `src/test/resources/mlkem/acvp-mlkem.txt` : ACVP-Server 의 `ML-KEM-keyGen-FIPS203`, `ML-KEM-encapDecap-FIPS203` 에서 일부를 뽑았다. 출처와 받은 날짜는 파일 머리말에 있다.
  * keyGen 18, encapsulation 18, decapsulation 30(변조 암호문 15 포함), 캡슐화 키 검사 30, 역캡슐화 키 검사 30 이 모두 일치한다.
  * 하이브리드 메시지는 JDK 25 의 HMAC-SHA3, AES-GCM, ChaCha20-Poly1305 로 독립 계산한 고정 벡터와 비교한다.
- [x] 상호운용성 테스트 : JDK 25 내장 ML-KEM 과 키 인코딩, 캡슐화/역캡슐화 교차 검증
  * 공개키 / 개인키 인코딩이 JDK 와 바이트 단위로 같다. JQRL 캡슐화 -> JDK 역캡슐화, JDK 캡슐화 -> JQRL 역캡슐화 모두 같은 공유 비밀이 나온다. (3개 파라미터 셋)

### 5단계 : 비대칭 - ML-DSA 전자서명 (0.4.0)
- [x] ML-DSA 핵심 연산 구현 (FIPS 204)
  * NTT, 다항식과 벡터 연산, Power2Round, Decompose, 힌트, 비트 패킹, 거부 샘플링
  * `MlDsa`. 모듈러 연산은 Barrett 환원(나눗셈 없음)이고, Decompose 도 곱셈으로 나눈다. 비밀 값에 의존하는 분기와 배열 인덱스가 없다.
    (서명의 거부 반복은 규격대로 반복 횟수만 드러낸다.)
- [x] KeyGen / Sign / Verify 구현
  * hedged(기본) 방식과 deterministic 방식을 모두 지원한다.
  * context 문자열은 0~255바이트이다.
  * `MlDsa.sign`(hedged), `signDeterministic`, `verify`. 개인키에서 공개키를 복원하는 `derivePublicKey` 도 있다.
- [x] HashML-DSA (사전 해시 방식) 지원 여부 검토 후 구현
  * 구현하였다. 해시는 SHA-224/256/384/512, SHA-512/224, SHA-512/256, SHA3-224/256/384/512, SHAKE128(32바이트), SHAKE256(64바이트)이다.
    SHA-2 는 JDK 의 `MessageDigest` 를 쓰므로 JDK 에 그 해시가 있어야 한다.
- [x] 파라미터 셋 ML-DSA-44 / 65 / 87 을 지원한다. 기본값은 65 이다.
- [x] `SignatureSpi`, `KeyPairGenerator`, `KeyFactory` SPI 와 Provider 등록
  * context 문자열은 `Signature.setParameter(AlgorithmParameterSpec)` 로 전달한다. `spec.SignatureParameterSpec`(컨텍스트, 결정적 여부, 사전 해시)을 쓴다.
  * OID : 2.16.840.1.101.3.4.3.17 ~ 19. JDK 25 와 같은 OID 임을 확인하였다.
  * 개인키는 ML-KEM 과 같이 `expandedKey` 형식이 기본이다. seed(32바이트), both 형식도 읽는다.
- [x] KAT 테스트 : NIST ACVP ML-DSA keyGen / sigGen / sigVer 벡터
  * `src/test/resources/mldsa/acvp-mldsa.txt` : keyGen 9, sigGen 24(결정적과 hedged, 순수와 사전 해시, 내부 인터페이스, 외부 μ), sigVer 29(올바른 서명 6, 변조된 메시지, 서명의 챌린지, z, 힌트 23)가 모두 일치한다.
- [x] 상호운용성 테스트 : JDK 25 내장 ML-DSA 와 서명/검증, 키 인코딩 교차 검증
  * 공개키와 개인키 인코딩이 바이트 단위로 같고, JQRL 서명을 JDK 가, JDK 서명을 JQRL 이 검증한다. (3개 파라미터 셋, 빈 컨텍스트)

### 6단계 : 비대칭 - SLH-DSA 전자서명 (0.5.0)
- [x] 해시 추상화 구현. SHA2 계열(JDK 내장 SHA-256/512 사용)과 SHAKE 계열을 지원한다.
  * `SlhHash`(추상)와 `Sha2`, `Shake` 구현. SHA2 는 128비트 강도에서 SHA-256, 192/256비트에서 H, T_l, H_msg, PRF_msg 에 SHA-512 를 쓴다. 주소는 22바이트로 압축한다.
- [x] WOTS+, XMSS, FORS, 하이퍼트리 구현 (FIPS 205)
  * `SlhDsa`. 해시 호출로만 이루어지므로 비밀 값에 의존하는 분기와 표 조회가 없다.
- [x] KeyGen / Sign / Verify 구현
  * 무작위 방식과 결정적 방식을 지원한다.
  * context 문자열과 HashSLH-DSA 지원을 검토한다.
  * 모두 구현하였다. `sign`(hedged), `signDeterministic`, `verify`, 사전 해시는 ML-DSA 와 같은 `sign.PreHash` 를 쓴다.
- [x] 파라미터 셋 범위 결정 및 구현. 12종(SHA2/SHAKE × 128/192/256 × s/f) 전부가 목표이다.
  * 12종 모두 구현하였고 모두 ACVP 벡터와 일치한다. (`SlhDsaParameterSet`)
- [x] `SignatureSpi`, `KeyPairGenerator`, `KeyFactory` SPI 와 Provider 등록
  * OID : 2.16.840.1.101.3.4.3.20 ~ 31. (SHA2-128s=20, 128f=21, 192s=22, 192f=23, 256s=24, 256f=25, SHAKE 는 26 ~ 31)
  * 개인키 PKCS#8 는 `OCTET STRING` 안에 `OCTET STRING`(4n 바이트)을 담는다. 감싸지 않은 4n 바이트도 읽는다.
    **JDK 25 에 SLH-DSA 가 없어 다른 구현과 교차 검증하지 못했다.** 규격 해석에 따른 형식이다.
- [x] KAT 테스트 : NIST ACVP SLH-DSA 벡터. 느린 파라미터 셋은 별도 프로파일로 분리한다.
  * `src/test/resources/slhdsa/acvp-slhdsa.txt` : keyGen 24(12종 모두 2개씩), sigGen 15(결정적과 hedged, 순수, 사전 해시, 내부 인터페이스), sigVer 18(올바른 서명 14, 변조 4)
  * 느린 셋(s)의 키 생성과 서명은 기본 실행에서 건너뛴다. `mvn verify -Djqrl.slow=true` 로 모두 실행한다. (JDK 6 에서 약 1분 10초) 검증은 12종 모두 항상 실행한다.
  * 별도 프로파일 대신 시스템 속성 `jqrl.slow` 를 쓴다. (Surefire 가 `-D` 속성을 시험 JVM 에 전달한다.)

### 7단계 : 안정화 및 보안 점검 (0.9.0)
- [x] 전체 코드 상수 시간성 검토. 비밀 데이터에 의존하는 분기나 배열 인덱스가 없는지 확인한다.
  * 소스를 모두 검토하였다. 결과와 의도된 예외(공개 데이터의 거부 샘플링, 서명 거부 반복 등)는 `docs/SECURITY.md` 1절에 있다.
  * 고친 것 : ML-DSA 비밀 계수 샘플링의 `b % 5`(나눗셈)를 곱셈과 시프트로 바꾸었다.
  * 시간 측정 기반 시험과 형식 검증은 하지 않았다. (자바에서는 상수 시간을 보장할 수 없다.)
- [x] 민감 데이터 소거 검토
  * 중간 버퍼와 키 객체를 점검한다.
  * `destroy()` 를 구현한다.
  * 중간 배열을 모두 점검해 `Zeroizer.wipe` 를 보강하였다. 입력을 모아 두는 버퍼는 `SecureBuffer`(비울 때 0 으로 덮음)로 바꾸었고, `AeadCipherCore` 는 직전 키 대신 (키, nonce) 해시 지문만 보관한다.
  * 정책과 자바의 한계는 `docs/SECURITY.md` 2절에 있다.
  * `toString()` 에 비밀값이 노출되지 않는지 확인한다.
- [x] 예외 메시지가 비밀 정보를 노출하지 않는지 점검
  * 모든 예외 메시지를 점검하였다. 길이, 이름, OID 같은 공개 정보만 들어 있다. 인증 실패는 원인을 구분하지 않는다. (`docs/SECURITY.md` 3절)
- [x] 스레드 안전성 정책 문서화. 엔진 객체는 스레드에 안전하지 않고, 키 객체는 불변으로 한다.
  * `docs/SECURITY.md` 4절. 상태 없는 정적 API 는 안전하고, 상태를 가진 엔진은 스레드마다 만든다.
- [x] Oracle JDK 6 / 8 과 OpenJDK 계열에서 Provider 경유 `Cipher` 동작 여부를 확인하고 결과를 문서화
  * Oracle JDK 6, 7, 8 은 `JCE cannot authenticate the provider JQRL` 로 거부한다. OpenJDK 계열(Azul Zulu 25)은 동작한다. `docs/SECURITY.md` 5절
  * 거부되는 JVM 에서는 `JqrlCipher` 파사드를 쓴다. (`MessageDigest`, `Signature`, `KeyPairGenerator`, `KeyFactory` 는 모든 JVM 에서 동작한다.)
- [x] 성능 측정. 연산별 처리 시간을 JDK 6 / 8 / 25 에서 측정해 기록한다.
  * `docs/PERFORMANCE.md`. 측정 프로그램은 `src/test/java/.../bench/Bench.java` 이다. (`mvn test` 에서는 실행되지 않는다.)
- [x] 금지 사항 점검 (`com.sun.*` 미사용, 외부 런타임 의존성 없음, Java 7 이상 API 미사용)
  * `PolicyTest` 가 모든 클래스 파일의 버전(50)과 금지된 API 참조 여부를 매번 검사한다. `docs/SECURITY.md` 6절
  * 라이브러리 버전을 0.9.0 으로 올렸다.

### 8단계 : 문서화 및 배포 (1.0.0)
- [x] README.md 작성 : 소개, 지원 알고리즘 표, 설치, Provider 등록 방법, 사용 예제(해시, 대칭, KEM/하이브리드, 서명), 제한 사항
  * 예제는 Provider 등록, 해시(SHA-3, SHAKE, HMAC, PBKDF2), 대칭(`JqrlCipher`, `Cipher`, 바이트 배열 API, 패스워드 기반 키)을 다룬다.
  * 하이브리드 암호화, 키 저장과 복원(PEM), KEM, 서명(ML-DSA, 서명 옵션, SLH-DSA)도 다룬다.
  * 모든 예제는 자바 6 문법이다. JDK 6 으로 컴파일하고 JDK 6 과 JDK 25 에서 실행해 확인하였다.
  * 제한 사항은 "0. 준비"의 JVM 별 표와 "주의 사항" 절에 있다.
- [x] README 영어판 제공
  * `README.md` 는 영어판, `README.ko.md` 는 한국어판이다. 두 문서 최상단에 서로 이동하는 링크가 있다.
  * README 를 고칠 때는 두 문서를 함께 고친다.
- [ ] 하이브리드 암호문 형식과 키 인코딩 형식 명세 문서 작성
- [ ] javadoc 전체 점검 및 생성
- [x] JAR, 소스 JAR, javadoc JAR 생성
  * MANIFEST 에 버전 정보와 `Automatic-Module-Name` 을 넣는다.
  * package 단계에서 `jqrl-<버전>.jar`, `-sources.jar`, `-javadoc.jar` 을 만든다. MANIFEST 에 `Implementation-*`, `Specification-*`, `Automatic-Module-Name: org.duckdns.hjow.jqrl` 이 들어간다.
- [ ] (보류) Oracle JCE 코드서명 인증서로 서명한 배포본 제공. 인증서 라이선스 조사 후 결정한다.
- [x] (선택) Maven Central 배포 준비
  * pom 에 Central 필수 항목(`url`, `licenses`, `developers`, `scm`)을 갖추었다. 홈페이지는 `https://github.com/HJOW/JQRL` 이다.
  * GPG 서명과 Central Portal 업로드(`central-publishing-maven-plugin`)는 `release` 프로파일에 둔다.
  * 배포 명령은 `mvn clean deploy -P release,compile-jdk6,test-jdk6 -Djdk6.home=...` 이다.
    * 배포본은 JDK 6 javac 로 컴파일하고 JDK 6 에서 테스트한다.
  * 실제 배포(공개)는 사용자가 실행한다. 배포한 버전은 HISTORY.md 에 적는다.

## 5. 테스트 전략
* 테스트 프레임워크는 JUnit 4.13.2 이다. test 범위로만 사용한다.
  * JDK 6 / 8 / 25 에서 모두 실행한다. 실행 방법은 README.md 를 참고한다.
* KAT 로 정확성을 검증한다.
  * NIST CAVP/ACVP 테스트 벡터를 `src/test/resources` 에 넣는다. 출처와 버전을 기록한다.
  * ACVP 의 JSON 은 테스트 코드 안의 간단한 파서로 읽는다. 또는 미리 텍스트 형식으로 변환해 둔다.
* 왕복 테스트를 한다. 무작위 키와 메시지로 암호화→복호화, 서명→검증, 캡슐화→역캡슐화를 반복한다.
* 변조 테스트를 한다. 암호문, 태그, 서명을 1비트씩 바꾸어 실패하는지 확인한다.
* 경계값 테스트를 한다. 빈 입력, 큰 입력, 잘못된 길이의 키와 암호문, 잘못된 context 길이를 다룬다.
* 상호운용성 테스트를 한다. 비교 대상은 JDK 25 의 SHA3, AES-GCM, ChaCha20-Poly1305, ML-KEM, ML-DSA 이다.
  * 이 테스트도 JDK 6 으로 컴파일되어야 한다. 그래서 JDK 알고리즘은 이름 문자열로만 조회한다.
  * 해당 알고리즘이 없는 JDK 에서는 `Assume` 으로 건너뛴다.
* 모든 테스트는 JDK 6 에서도 실행 가능해야 한다. 상호운용성 테스트는 예외이다.

## 6. 보안 원칙
* 난수는 `SecureRandom` 만 사용한다. 호출자가 `SecureRandom` 을 직접 넘길 수도 있다.
* 비밀값에 의존하는 분기와 테이블 조회를 피한다. 비교는 상수 시간 함수로만 한다.
* 사용이 끝난 비밀 버퍼는 0 으로 덮어쓴다.
* 표준 문서(FIPS)의 입력 검증 절차를 생략하지 않는다.
* 자체 설계 암호는 만들지 않는다. 하이브리드 암호화도 표준 구성요소(KEM, KDF, AEAD)의 조합으로만 구성한다.

## 7. 버전 계획
| 버전 | 내용 |
|---|---|
| 0.1.0 | 공통 기반, SHA-3 / SHAKE, HMAC, HKDF |
| 0.2.0 | AES-256-GCM, ChaCha20-Poly1305 |
| 0.3.0 | ML-KEM, 하이브리드 비대칭 암호화 |
| 0.4.0 | ML-DSA |
| 0.5.0 | SLH-DSA |
| 0.9.0 | 안정화, 보안 점검 |
| 1.0.0 | 문서 완비, 정식 배포 |

## 8. 향후 검토 (이번 범위 밖)
* FN-DSA (Falcon 기반, FIPS 206)
  * 부동소수점 연산이 필요해 상수 시간 구현이 까다롭다.
* HQC (NIST 가 추가로 선정한 KEM)
* 고전 암호와 결합한 하이브리드 KEM (X25519 + ML-KEM 등)
  * JDK 6 에는 X25519 가 없어서 직접 구현해야 한다.
* HPKE (RFC 9180) 와 ML-KEM 결합 규격 적용
* Java 21 이상용 `javax.crypto.KEMSpi` 어댑터. Multi-Release JAR 로 별도 제공한다.
* LMS / XMSS 상태 유지형 해시 기반 서명 (NIST SP 800-208)

## 9. 결정 사항 (2026-12-08 확정)
| # | 항목 | 결정 |
|---|---|---|
| 1 | 테스트용 JUnit 4 의존성 | 허용한다. test 범위로만 쓰고 배포 JAR 에는 포함하지 않는다. |
| 2 | 대칭 알고리즘 범위 | AES-256-GCM 과 ChaCha20-Poly1305 를 모두 구현한다. |
| 3 | Oracle JCE 코드서명 인증서 | **보류**한다. 라이선스 조사 후 결정한다. 그때까지 Oracle JDK 에서는 `JqrlCipher` 파사드로 지원한다. |
| 4 | 하이브리드 암호문 형식 | 1.0 에서는 단순한 자체 형식(KEM + HKDF + AES-GCM)으로 한다. HPKE 기반은 향후 검토한다. |
| 5 | SLH-DSA 파라미터 셋 범위 | 12종 전부로 한다. 테스트 시간이 길면 일부만 기본 테스트에 넣는다. |
| 6 | 기본 패키지명 | `org.duckdns.hjow.jqrl` |
| 7 | 라이선스 | Apache License 2.0 |
| 8 | 환경 확인 문제 1~5 (JCE 서명, AES 직접 구현, 소스 경로, 인코딩, JDK 25 상호운용성 테스트) | 모두 권장안대로 진행한다. |

## 10. 참고 규격
* FIPS 202 : SHA-3 Standard (SHA-3, SHAKE)
* FIPS 203 : ML-KEM (Module-Lattice-Based Key-Encapsulation Mechanism)
* FIPS 204 : ML-DSA (Module-Lattice-Based Digital Signature Algorithm)
* FIPS 205 : SLH-DSA (Stateless Hash-Based Digital Signature Algorithm)
* FIPS 197 : AES, NIST SP 800-38D : GCM
* RFC 2104 : HMAC, RFC 5869 : HKDF, RFC 8439 : ChaCha20-Poly1305
* IETF LAMPS 의 ML-KEM / ML-DSA / SLH-DSA X.509 알고리즘 식별자 규격
* NIST ACVP-Server 테스트 벡터 (github.com/usnistgov/ACVP-Server)
* Java Cryptography Architecture (JCA) Reference Guide, "How to Implement a Provider" 문서
