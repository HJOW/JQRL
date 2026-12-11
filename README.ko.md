[English](README.md) | **한국어**

# JQRL

Java - Quantum Resistance encrypting Library (자바 양자 내성 암호 라이브러리)

구 버전의 자바 런타임 (자바 6 이상) 에서 양자 내성 암호화를 이용할 수 있도록 하기 위한 라이브러리입니다.    
외부 런타임 의존성이 없는 단일 JAR 로 제공되며 Maven 을 통해서도 사용할 수 있습니다.    
자바 표준 암호 API(`MessageDigest`, `Signature`, `KeyPairGenerator`, `Cipher` 등) 혹은 이와 유사한 방식으로 이용할 수 있도록 개발되었습니다.

## 참고 사항

Maven 을 이용해 빌드하며, Maven Central 배포 등을 위해, 빌드 시에는 JDK 1.8 이 필요합니다.    
Maven 은 3.8 버전을 사용합니다.
    
이 프로젝트는 AI 를 적극 사용하여 개발됩니다.
    
## 참고 사항 (이후는 AI 작성)

> **안정화 단계 (0.9.0)** : 빌드 기반과 공통 기반(바이트 유틸, DER/PEM 키 인코딩, 키 클래스 규약, Provider 골격)과 해시(SHA-3, SHAKE, HMAC, HKDF), 대칭 암호(AES-256-GCM, ChaCha20-Poly1305), 키 캡슐화(ML-KEM)와 하이브리드 비대칭 암호화, 전자서명(ML-DSA, SLH-DSA)까지 갖추어져 있다. 안정화 점검을 마쳤고(`docs/SECURITY.md`, `docs/PERFORMANCE.md`), Maven Central 에 배포되었다. 정식 문서화가 남아 있다.
> 진행 상황은 [PLAN.md](PLAN.md), 작업 이력은 [HISTORY.md](HISTORY.md) 를 참고한다.

## 지원 알고리즘

| 구분 | 알고리즘 | 규격 |
|---|---|---|
| 단방향 (해시) | SHA3-224/256/384/512, SHAKE128/256 | FIPS 202 |
| 양방향 (대칭) | AES-256-GCM, ChaCha20-Poly1305 | FIPS 197, SP 800-38D, RFC 8439 |
| 비대칭 (키 캡슐화 / 암호화) | ML-KEM-512/768/1024, ML-KEM 기반 하이브리드 암호화 | FIPS 203 |
| 비대칭 (전자서명) | ML-DSA-44/65/87, SLH-DSA (12종 파라미터 셋) | FIPS 204, FIPS 205 |

## Maven

`pom.xml` 의 `<dependencies>` 에 다음 의존성을 추가한다.

```xml
<dependency>
  <groupId>org.duckdns.hjow</groupId>
  <artifactId>jqrl</artifactId>
  <version>0.9.0</version>
</dependency>
```

## 사용 예제

* 모든 예제는 자바 6 문법으로 작성했다. try-with-resources, 람다, 다이아몬드 연산자를 쓰지 않는다.
* 예제는 JDK 6 에서 컴파일하고 JDK 6 과 JDK 25 에서 실행해 확인하였다.
* 예외 처리는 생략했다. 각 코드는 `throws Exception` 을 선언한 메소드 안에 있다고 가정한다.
* `import` 는 그 클래스가 처음 나오는 예제에만 적었다.
* 바이트 배열을 문자열로 나타낼 때는 `org.duckdns.hjow.jqrl.util.Hex`, `Base64Codec` 을 쓴다.

### 0. 준비 : Provider 등록

```java
import org.duckdns.hjow.jqrl.provider.JqrlProvider;

JqrlProvider.install();   // 프로그램을 시작할 때 한 번 부른다. 여러 번 불러도 안전하다.
```

등록한 뒤에는 자바 표준 API 에 Provider 이름 `"JQRL"` 을 주어 쓴다.
다만 `javax.crypto.Cipher` 는 JVM 에 따라 쓸 수 없으므로, 같은 메소드 구성의 `JqrlCipher` 를 함께 제공한다.

| 용도 | API | Oracle JDK (6, 7, 8 에서 확인) | OpenJDK 계열 (Azul Zulu 25, Microsoft OpenJDK 25 에서 확인) |
|---|---|---|---|
| 해시, 서명, 키 생성과 복원 | `MessageDigest`, `Signature`, `KeyPairGenerator`, `KeyFactory` | 사용 가능 | 사용 가능 |
| 대칭 암호화, 하이브리드 암호화 | `javax.crypto.Cipher` | **사용 불가** (서명되지 않은 JCE Provider 거부) | 사용 가능 |
| 대칭 암호화, 하이브리드 암호화 | `org.duckdns.hjow.jqrl.cipher.JqrlCipher` | 사용 가능 | 사용 가능 |

어느 JVM 에서 실행될지 모르면 암호화에는 `JqrlCipher` 를 쓴다. 자세한 내용은 [docs/SECURITY.md](docs/SECURITY.md) 5절에 있다.

### 1. 단방향 암호화 (해시)

#### SHA-3

```java
import java.security.MessageDigest;
import org.duckdns.hjow.jqrl.digest.KeccakDigest;
import org.duckdns.hjow.jqrl.util.Hex;

MessageDigest md = MessageDigest.getInstance("SHA3-256", "JQRL");   // SHA3-224, SHA3-384, SHA3-512 도 있다.
byte[] hash = md.digest("hello".getBytes("UTF-8"));
System.out.println(Hex.encode(hash));
// 3338be694f50c5f338814986cdf0686453a888b84f424d792af4b9202398f392

// Provider 를 등록하지 않고 직접 만들 수도 있다.
MessageDigest md2 = new KeccakDigest.Sha3_256();
```

#### SHAKE (원하는 길이로 출력)

```java
import org.duckdns.hjow.jqrl.digest.Shake;

byte[] data = "hello".getBytes("UTF-8");
byte[] out = Shake.shake256(data, 64);       // 64바이트 출력

// 나누어 꺼낼 수도 있다. first 와 next 를 이으면 위의 out 과 같다.
Shake xof = Shake.shake256();
xof.update(data);
byte[] first = xof.squeeze(32);
byte[] next = xof.squeeze(32);
```

`MessageDigest.getInstance("SHAKE256", "JQRL")` 도 쓸 수 있다. 이때 출력은 64바이트로 고정된다. (`SHAKE128` 은 32바이트)

#### HMAC (메시지 인증 코드)

```java
import org.duckdns.hjow.jqrl.digest.Hmac;
import org.duckdns.hjow.jqrl.symmetric.SymmetricKeys;
import org.duckdns.hjow.jqrl.util.ConstantTime;

byte[] key = SymmetricKeys.randomBytes(32, null);          // 보내는 쪽과 받는 쪽이 나누어 가진 비밀 키
byte[] message = "주문 번호 1234".getBytes("UTF-8");
byte[] tag = Hmac.mac("HmacSHA3-256", key, message);       // 메시지와 함께 보낸다.

// 받는 쪽 : 태그를 다시 계산해 상수 시간으로 비교한다. (receivedTag 는 함께 받은 태그)
boolean valid = ConstantTime.equals(Hmac.mac("HmacSHA3-256", key, message), receivedTag);
```

알고리즘 이름은 `HmacSHA3-224/256/384/512`, `HmacSHA256` 등이다. 키에서 여러 키를 뽑을 때는 `Hkdf.derive` 를 쓴다.

#### 비밀번호 저장 (PBKDF2)

```java
import org.duckdns.hjow.jqrl.digest.Pbkdf2;
import org.duckdns.hjow.jqrl.util.Zeroizer;

// 저장 : 사용자마다 무작위 솔트를 만들고, 솔트와 결과를 함께 저장한다.
byte[] salt = SymmetricKeys.randomBytes(16, null);
byte[] stored = Pbkdf2.derive("HmacSHA512", password, salt, 210000, 32);   // password 는 char[]
Zeroizer.wipe(password);                                                  // 다 쓴 비밀번호는 지운다.

// 확인 : 같은 솔트와 반복 횟수로 다시 계산해 비교한다. (input 은 사용자가 입력한 char[])
byte[] computed = Pbkdf2.derive("HmacSHA512", input, salt, 210000, 32);
Zeroizer.wipe(input);
boolean match = ConstantTime.equals(computed, stored);
```

반복 횟수는 클수록 무차별 대입이 어려워진다. 최신 권고(OWASP 등)를 따른다.

### 2. 양방향 암호화 (대칭)

AES-256-GCM 과 ChaCha20-Poly1305 를 제공한다. 둘 다 암호화와 함께 변조 검사(인증 태그)를 하는 AEAD 방식이다.

#### JqrlCipher (모든 JVM)

```java
import javax.crypto.SecretKey;
import org.duckdns.hjow.jqrl.cipher.JqrlCipher;
import org.duckdns.hjow.jqrl.spec.AeadParameterSpec;

byte[] plain = "비밀 메시지".getBytes("UTF-8");
byte[] aad = "header-v1".getBytes("UTF-8");           // 추가 인증 데이터 (선택). 암호화하지 않고 변조만 막는다.
SecretKey key = SymmetricKeys.generateAesKey(null);   // AES-256 키 (32바이트)

// 암호화
JqrlCipher enc = JqrlCipher.getInstance("AES_256/GCM/NoPadding");
enc.init(JqrlCipher.ENCRYPT_MODE, key);               // nonce(12바이트)는 무작위로 만들어진다.
enc.updateAAD(aad);
byte[] sealed = enc.doFinal(plain);                   // 암호문 || 인증 태그(16바이트)
byte[] nonce = enc.getIV();                           // 비밀이 아니다. 암호문과 함께 저장하거나 보낸다.

// 복호화
JqrlCipher dec = JqrlCipher.getInstance("AES_256/GCM/NoPadding");
dec.init(JqrlCipher.DECRYPT_MODE, key, new AeadParameterSpec(nonce, 128));   // 128 : 태그 길이(비트)
dec.updateAAD(aad);
byte[] opened = dec.doFinal(sealed);                  // 암호문이나 aad 가 바뀌었으면 BadPaddingException
```

* **ChaCha20-Poly1305**
  * 변환 이름은 `"ChaCha20-Poly1305"`, 키는 `SymmetricKeys.generateChaCha20Key(null)` 로 만든다. 나머지는 같다.
  * 이 라이브러리의 순수 자바 구현에서는 AES-256-GCM 보다 훨씬 빠르다. 큰 데이터에 권장한다. ([docs/PERFORMANCE.md](docs/PERFORMANCE.md))
* **nonce** : 같은 키로 같은 nonce 를 두 번 쓰면 안전성이 무너진다.
  * 암호화할 때 nonce 를 지정하지 않으면 무작위로 만들어지므로 안전하다.
  * `JqrlCipher` 는 같은 키와 nonce 로 다시 암호화하는 것을 막는다. 같은 객체로 다시 암호화하려면 `init` 을 다시 부른다.
* **키 저장과 복원**
  * `key.getEncoded()` 로 32바이트를 꺼내 보관한다.
  * 복원할 때는 `new SecretKeySpec(keyBytes, "AES")` 로 만든다.
  * 알고리즘 이름은 AES-256-GCM 이면 `"AES"`, ChaCha20-Poly1305 이면 `"ChaCha20"` 이어야 한다.

#### 패스워드로 암호화

```java
import javax.crypto.spec.SecretKeySpec;

byte[] salt = SymmetricKeys.randomBytes(16, null);    // 암호문과 함께 저장한다. 복호화할 때 같은 솔트로 키를 다시 만든다.
SecretKey key = new SecretKeySpec(Pbkdf2.derive("HmacSHA512", password, salt, 210000, 32), "AES");
Zeroizer.wipe(password);
// 이후는 위의 JqrlCipher 예제와 같다.
```

#### javax.crypto.Cipher (OpenJDK 계열)

```java
import javax.crypto.Cipher;

Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding", "JQRL");   // "ChaCha20-Poly1305" 도 있다.
cipher.init(Cipher.ENCRYPT_MODE, key);
byte[] sealed = cipher.doFinal(plain);
byte[] nonce = cipher.getIV();

cipher.init(Cipher.DECRYPT_MODE, key, new AeadParameterSpec(nonce, 128));   // 자바 7 이상이면 GCMParameterSpec 도 된다.
byte[] opened = cipher.doFinal(sealed);
```

Oracle JDK 에서는 `Cipher.getInstance` 가 `SecurityException: JCE cannot authenticate the provider JQRL` 을 던진다.

#### 바이트 배열 API

```java
import org.duckdns.hjow.jqrl.symmetric.AesGcm;

byte[] key = SymmetricKeys.randomBytes(32, null);
byte[] nonce = SymmetricKeys.randomBytes(12, null);       // 같은 키로 같은 nonce 를 두 번 쓰지 않는다.
AesGcm gcm = new AesGcm();                                // ChaCha20Poly1305 도 같은 메소드를 가진다.
byte[] sealed = gcm.encrypt(key, nonce, null, plain, 16);   // aad 없음(null), 태그 16바이트
byte[] opened = gcm.decrypt(key, nonce, null, sealed, 16);  // 변조되었으면 TagMismatchException
```

이 API 는 nonce 재사용을 막지 않는다. nonce 관리는 호출하는 쪽이 책임진다.

### 3. 비대칭 암호화 (ML-KEM 하이브리드 암호화)

ML-KEM 은 키 캡슐화 방식(KEM)이라서 데이터를 직접 암호화하지 않는다.
JQRL 의 하이브리드 암호화는 다음 순서로 동작한다. 형식은 [docs/HYBRID_FORMAT.md](docs/HYBRID_FORMAT.md) 에 있다.

1. 받는 사람의 공개키로 공유 비밀을 캡슐화한다.
2. 공유 비밀에서 HKDF 로 키를 만든다.
3. 그 키로 AES-256-GCM 또는 ChaCha20-Poly1305 암호화를 한다.

#### 키 쌍 만들기

```java
import java.security.KeyPair;
import java.security.KeyPairGenerator;

KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-KEM-768", "JQRL");   // ML-KEM-512, ML-KEM-1024 도 있다.
KeyPair keyPair = kpg.generateKeyPair();
```

#### 암호화와 복호화

```java
// 보내는 쪽 : 받는 사람의 공개키로 암호화한다.
JqrlCipher enc = JqrlCipher.getInstance("ML-KEM-768/AES-256-GCM");   // 뒷부분은 ChaCha20-Poly1305 도 된다.
enc.init(JqrlCipher.ENCRYPT_MODE, keyPair.getPublic());
byte[] message = enc.doFinal(plain);         // ML-KEM-768 이면 평문보다 1108바이트 길다.

// 받는 쪽 : 자기 개인키로 복호화한다.
JqrlCipher dec = JqrlCipher.getInstance("ML-KEM-768/AES-256-GCM");
dec.init(JqrlCipher.DECRYPT_MODE, keyPair.getPrivate());
byte[] opened = dec.doFinal(message);        // 변조되었거나 키가 다르면 BadPaddingException
```

* nonce 를 따로 주고받지 않는다. 메시지마다 새로 캡슐화하므로 같은 객체로 계속 암호화해도 된다.
* `updateAAD` 로 추가 인증 데이터를 넣을 수 있다.
* OpenJDK 계열에서는 `Cipher.getInstance("ML-KEM-768/AES-256-GCM/NoPadding", "JQRL")` 로도 쓸 수 있다.
* 같은 기능을 정적 메소드로도 제공한다.

```java
import org.duckdns.hjow.jqrl.hybrid.HybridEncryption;
import org.duckdns.hjow.jqrl.kem.MlKemPrivateKey;
import org.duckdns.hjow.jqrl.kem.MlKemPublicKey;

byte[] message = HybridEncryption.encrypt((MlKemPublicKey) keyPair.getPublic(),
        HybridEncryption.AEAD_CHACHA20_POLY1305, null, plain, null);    // aad 없음, 기본 SecureRandom
byte[] opened = HybridEncryption.decrypt((MlKemPrivateKey) keyPair.getPrivate(), null, message);
```

#### 키 저장과 불러오기 (X.509 / PKCS#8 / PEM)

공개키는 X.509, 개인키는 PKCS#8 형식으로 인코딩된다. 4절의 서명 키도 방법이 같다.

```java
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import org.duckdns.hjow.jqrl.asn1.Pem;

// 저장 : PEM 문자열로 바꾼다. 개인키는 암호화되지 않은 상태이므로 안전하게 보관한다.
String publicPem = Pem.encode(Pem.LABEL_PUBLIC_KEY, keyPair.getPublic().getEncoded());
String privatePem = Pem.encode(Pem.LABEL_PRIVATE_KEY, keyPair.getPrivate().getEncoded());

// 불러오기 : 서명 키는 KeyFactory 이름을 "ML-DSA", "SLH-DSA" 로 바꾼다.
KeyFactory kf = KeyFactory.getInstance("ML-KEM", "JQRL");
PublicKey publicKey = kf.generatePublic(new X509EncodedKeySpec(Pem.decode(publicPem, Pem.LABEL_PUBLIC_KEY)));
PrivateKey privateKey = kf.generatePrivate(new PKCS8EncodedKeySpec(Pem.decode(privatePem, Pem.LABEL_PRIVATE_KEY)));
```

ML-KEM 과 ML-DSA 의 키 인코딩은 JDK 24 이상의 내장 구현과 같다. 그래서 서로의 키를 읽을 수 있다.

#### KEM 을 직접 쓰기 (공유 비밀 합의)

```java
import org.duckdns.hjow.jqrl.digest.Hkdf;
import org.duckdns.hjow.jqrl.kem.JqrlKem;

JqrlKem kem = JqrlKem.getInstance("ML-KEM-768");

// 보내는 쪽
JqrlKem.Encapsulated e = kem.newEncapsulator(keyPair.getPublic()).encapsulate();
SecretKey senderSecret = e.key();                  // 공유 비밀 (32바이트)
byte[] encapsulation = e.encapsulation();          // 받는 쪽에 보낸다. (ML-KEM-768 은 1088바이트)

// 받는 쪽
SecretKey receiverSecret = kem.newDecapsulator(keyPair.getPrivate()).decapsulate(encapsulation);

// 공유 비밀을 그대로 키로 쓰지 말고 KDF 로 용도별 키를 만든다. (양쪽이 같은 값을 얻는다)
byte[] info = "my-app v1 session key".getBytes("UTF-8");
byte[] sessionKey = Hkdf.derive("HmacSHA3-256", null, receiverSecret.getEncoded(), info, 32);
```

`JqrlKem` 은 Java 21 의 `javax.crypto.KEM` 과 같은 모양이다.

### 4. 전자서명

#### ML-DSA

```java
import java.security.Signature;

KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-DSA-65", "JQRL");   // ML-DSA-44, ML-DSA-87 도 있다.
KeyPair keyPair = kpg.generateKeyPair();
byte[] message = "계약서 본문".getBytes("UTF-8");

// 서명
Signature signer = Signature.getInstance("ML-DSA-65", "JQRL");
signer.initSign(keyPair.getPrivate());
signer.update(message);
byte[] signature = signer.sign();            // ML-DSA-65 의 서명은 3309바이트

// 검증
Signature verifier = Signature.getInstance("ML-DSA-65", "JQRL");
verifier.initVerify(keyPair.getPublic());
verifier.update(message);
boolean valid = verifier.verify(signature);
```

* 이름 `"ML-DSA"` 는 키가 가진 파라미터 셋을 따른다.
* 서명은 기본적으로 hedged 방식(무작위 값을 섞음)이라서, 같은 메시지라도 서명할 때마다 값이 다르다.

#### 컨텍스트 문자열, 결정적 서명, 사전 해시

`Signature.setParameter` 에 `SignatureParameterSpec` 을 준다. 서명하는 쪽과 검증하는 쪽이 같은 값을 지정해야 한다.

```java
import org.duckdns.hjow.jqrl.spec.SignatureParameterSpec;

SignatureParameterSpec spec = SignatureParameterSpec.withContext("my-app/contract".getBytes("UTF-8"));

Signature signer = Signature.getInstance("ML-DSA-65", "JQRL");
signer.setParameter(spec);
signer.initSign(keyPair.getPrivate());
signer.update(message);
byte[] signature = signer.sign();

Signature verifier = Signature.getInstance("ML-DSA-65", "JQRL");
verifier.setParameter(spec);                 // 컨텍스트가 다르면 검증에 실패한다.
verifier.initVerify(keyPair.getPublic());
verifier.update(message);
boolean valid = verifier.verify(signature);
```

| 생성 방법 | 의미 |
|---|---|
| `SignatureParameterSpec.withContext(byte[])` | 컨텍스트 문자열(0~255바이트)을 지정한다. 용도가 다른 서명을 구분한다. |
| `SignatureParameterSpec.deterministicSignature()` | 결정적 서명. 같은 키와 메시지면 서명이 항상 같다. |
| `SignatureParameterSpec.preHashed("SHA3-512")` | 사전 해시(HashML-DSA, HashSLH-DSA). `SHA-256`, `SHA-512`, `SHA3-256`, `SHAKE256` 등 |
| `new SignatureParameterSpec(context, deterministic, preHash)` | 위의 세 가지를 함께 지정한다. |

#### SLH-DSA (해시 기반 서명)

안전성이 해시 함수에만 기대는 보수적인 서명이다. 사용법은 ML-DSA 와 같고 이름만 다르다.

```java
KeyPair keyPair = KeyPairGenerator.getInstance("SLH-DSA-SHA2-128f", "JQRL").generateKeyPair();

Signature signer = Signature.getInstance("SLH-DSA-SHA2-128f", "JQRL");
signer.initSign(keyPair.getPrivate());
signer.update(message);
byte[] signature = signer.sign();            // 17088바이트

Signature verifier = Signature.getInstance("SLH-DSA-SHA2-128f", "JQRL");
verifier.initVerify(keyPair.getPublic());
verifier.update(message);
boolean valid = verifier.verify(signature);
```

* 파라미터 셋은 `SLH-DSA-{SHA2|SHAKE}-{128|192|256}{s|f}` 12종이다.
* `f` 셋은 서명이 빠르고 크다. 128f 는 17088바이트이다.
* `s` 셋은 서명이 작지만 서명에 수 초가 걸린다. 128s 는 7856바이트이다. ([docs/PERFORMANCE.md](docs/PERFORMANCE.md))

### 주의 사항

* `JqrlCipher`, `Signature`, `Shake`, `Hmac` 같은 엔진 객체는 스레드에 안전하지 않다. 스레드마다 따로 만든다.
  * 키 객체는 불변이라서 공유해도 된다. ([docs/SECURITY.md](docs/SECURITY.md) 4절)
* 개인키와 대칭키 객체는 `destroy()` 로 내용을 지울 수 있다.
  * 자바에서는 메모리 소거와 상수 시간 실행을 완전히 보장할 수 없다. 한계는 [docs/SECURITY.md](docs/SECURITY.md) 에 있다.
* 이 라이브러리는 외부 보안 감사를 받지 않았다.

## 빌드

### 필요한 도구

| 도구 | 필수 여부 | 용도 |
|---|---|---|
| JDK 8 | 필수 | Maven 구동, 컴파일(`-source 1.6 -target 1.6`), 테스트, javadoc 검사, API 문서 생성 |
| Maven 3.8 이상 | 필수 | 빌드 |
| JDK 6 | 선택 | JDK 6 의 `javac` 로 엄격하게 컴파일(`compile-jdk6`), JDK 6 에서 테스트(`test-jdk6`) |
| JDK 25 | 선택 | JDK 25 에서 테스트(`test-jdk25`). JDK 내장 SHA3, ML-KEM, ML-DSA 와의 상호운용성 테스트를 포함한다. |

* 기본 빌드는 Maven 을 구동한 JDK 8 하나만 쓴다. 다른 JDK 는 필요한 사람만 설치한다.
* JDK 12 이상의 `javac` 는 `-source 1.6` 을 지원하지 않는다. 그래서 Maven 은 JDK 8 로 구동한다.

### 명령

아래 예시는 Windows 명령 프롬프트 기준이다. 경로는 각자의 환경에 맞게 바꾼다.

```bat
set JAVA_HOME=C:\path\to\jdk1.8

rem 컴파일 + 테스트 + JAR, 소스 JAR, javadoc JAR 생성 + javadoc 검사
mvn clean verify

rem API 문서 생성 (결과 : target/site/apidocs)
mvn javadoc:javadoc
```

결과물은 `target` 폴더에 생성된다.

| 파일 | 내용 |
|---|---|
| `jqrl-<버전>.jar` | 라이브러리. MANIFEST 에 버전 정보와 `Automatic-Module-Name: org.duckdns.hjow.jqrl` 이 들어 있다. |
| `jqrl-<버전>-sources.jar` | 소스 |
| `jqrl-<버전>-javadoc.jar` | API 문서 |

### 다른 JDK 로 검사하기 (선택)

JDK 경로는 `pom.xml` 에 적지 않는다. 각자 명령행이나 자기 `settings.xml` 로 지정한다.

| 프로파일 | 하는 일 | 지정할 속성 |
|---|---|---|
| `compile-jdk6` | JDK 6 의 `javac` 로 컴파일한다. 자바 7 이상에서 추가된 클래스나 메소드를 쓰면 컴파일 단계에서 실패한다. | `jdk6.home` |
| `test-jdk6` | JDK 6 에서 테스트한다. | `jdk6.home` |
| `test-jdk8` | JDK 8 에서 테스트한다. (Maven 을 다른 JDK 로 구동한 경우) | `jdk8.home` |
| `test-jdk25` | JDK 25 에서 테스트한다. | `jdk25.home` |

```bat
rem JDK 6 으로 컴파일하고 JDK 6 에서 테스트한다.
mvn clean verify -P compile-jdk6,test-jdk6 -Djdk6.home="C:\path\to\jdk1.6"

rem JDK 25 에서 테스트한다.
mvn clean verify -P test-jdk25 -Djdk25.home="C:\path\to\jdk-25"

rem 그 밖의 JDK 에서 테스트한다. JDK 경로와 그 JDK 의 java.specification.version 값을 준다.
mvn clean verify -Dtest.jdk.home="C:\path\to\jdk-21" -Dtest.java.spec=21
```

매번 지정하기 번거로우면 자기 `settings.xml`(`~/.m2/settings.xml` 등)에 경로를 적어 둔다.

```xml
<settings>
  <profiles>
    <profile>
      <id>jqrl-jdks</id>
      <properties>
        <jdk6.home>C:/path/to/jdk1.6</jdk6.home>
        <jdk25.home>C:/path/to/jdk-25</jdk25.home>
      </properties>
    </profile>
  </profiles>
  <activeProfiles>
    <activeProfile>jqrl-jdks</activeProfile>
    <!-- 항상 JDK 6 으로 컴파일하려면 아래 줄을 넣는다. -->
    <!-- <activeProfile>compile-jdk6</activeProfile> -->
  </activeProfiles>
</settings>
```

이렇게 해 두면 `mvn clean verify -P compile-jdk6,test-jdk6` 처럼 프로파일 이름만 주면 된다.
프로파일을 쓰면서 JDK 경로를 지정하지 않으면 `validate` 단계에서 어떤 속성이 필요한지 알려 주고 멈춘다.

### Maven Central 배포

GPG 서명과 Central 업로드는 `release` 프로파일에서만 실행된다. 평소 빌드(`mvn clean verify`)에는 GPG 가 필요 없다.

필요한 준비는 다음과 같다.
* `settings.xml` 의 `<servers>` 에 id 가 `central` 인 서버를 두고, Central Portal 에서 발급한 사용자 토큰을 적는다.
* GPG 키를 만들고 공개키를 키 서버에 올린다.
  * 여러 키가 있으면 `settings.xml` 프로파일의 `gpg.keyname` 속성으로 서명 키를 지정한다.
  * `gpg` 가 PATH 에 없으면 `gpg.executable` 속성으로 실행 파일을 지정한다.
* 배포본은 JDK 6 의 `javac` 로 컴파일하고 JDK 6 에서 테스트한 뒤 올린다. 그래서 `jdk6.home` 도 지정한다.

```bat
rem 서명한 묶음을 만들어 Central Portal 에 올린다. (autoPublish : 검증을 통과하면 바로 공개된다.)
mvn clean deploy -P release,compile-jdk6,test-jdk6 -Djdk6.home="C:\path\to\jdk1.6"

rem 올리지 않고 묶음(target/central-publishing/central-bundle.zip)만 만들어 확인한다.
mvn clean deploy -P release,compile-jdk6,test-jdk6 -Djdk6.home="C:\path\to\jdk1.6" -DskipUpload=true
```

* GPG 암호는 gpg-agent 의 입력 창으로 입력한다.
* Central 에 공개된 버전은 지우거나 덮어쓸 수 없다. 버전을 올린 뒤 배포한다.

### 빌드가 자동으로 검사하는 것

* **자바 6 호환성**
  * 기본 빌드에서는 `PolicyTest` 가 검사한다.
    * 모든 클래스 파일이 버전 50(자바 6)인지 확인한다.
    * `com.sun`, `sun.misc`, 스프링, 자바 7 이상의 주요 클래스(`java.util.Objects` 등)를 참조하지 않는지 확인한다.
  * 자바 7 이상에서 추가된 *메소드*까지 확실히 잡으려면 `compile-jdk6` 프로파일로 컴파일한다. 배포 전에는 반드시 이 프로파일로 확인한다.
* **javadoc 누락** : `verify` 단계에서 Maven 을 구동한 JDK 의 `javac` 를 `-Xdoclint:all/private` 로 실행해 main 과 test 소스를 모두 검사한다.
  * private 멤버까지 포함해, 주석이 없거나 `@param` / `@return` / `@throws` 가 빠지면 실패한다.
  * 기본 생성자에 대한 주석 누락은 검사하지 못한다. 그래서 생성자는 항상 명시적으로 작성하고 주석을 단다.
* **테스트 실행 JDK** : `RuntimeEnvironmentTest` 가 지정한 JDK 에서 실제로 테스트가 돌았는지 확인한다.

### IDE 사용 시 참고

* 최신 Eclipse JDT 와 VS Code Java 확장은 컴파일 수준 1.6 을 지원하지 않는다. 그래서 IDE 에 "Compiling for Java version '1.6' is no longer supported" 오류가 표시될 수 있다.
* 자바 6 호환성의 기준은 Maven 빌드 결과이다.

## 라이선스

[Apache License 2.0](LICENSE) 을 따른다. 저작권 고지는 [NOTICE](NOTICE) 를 참고한다.
