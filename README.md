**English** | [한국어](README.ko.md)

# JQRL

Java - Quantum Resistance encrypting Library

A library that brings quantum-resistant cryptography to older Java runtimes (Java 6 and later).    
It ships as a single JAR with no external runtime dependencies, and is also available through Maven.    
It is designed to be used through the standard Java cryptography APIs (`MessageDigest`, `Signature`, `KeyPairGenerator`, `Cipher`, etc.) or in a similar way.

## Notes

The project is built with Maven. JDK 1.8 is required for building, for reasons such as publishing to Maven Central.    
Maven 3.8 is used.
    
This project is developed with extensive use of AI.
    
## Notes (the rest is written by AI)

> **Stabilization stage (0.9.0)** : The build infrastructure and common foundation (byte utilities, DER/PEM key encoding, key class conventions, Provider skeleton), hashes (SHA-3, SHAKE, HMAC, HKDF), symmetric ciphers (AES-256-GCM, ChaCha20-Poly1305), key encapsulation (ML-KEM) with hybrid asymmetric encryption, and digital signatures (ML-DSA, SLH-DSA) are all in place. The stabilization review is complete (`docs/SECURITY.md`, `docs/PERFORMANCE.md`), and the library has been published to Maven Central. Formal documentation remains.
> See [PLAN.md](PLAN.md) for progress and [HISTORY.md](HISTORY.md) for the work history.
> PLAN.md, HISTORY.md and the documents under `docs/` (SECURITY, PERFORMANCE, HYBRID_FORMAT) are written in Korean.

## Supported algorithms

| Category | Algorithm | Specification |
|---|---|---|
| One-way (hash) | SHA3-224/256/384/512, SHAKE128/256 | FIPS 202 |
| Two-way (symmetric) | AES-256-GCM, ChaCha20-Poly1305 | FIPS 197, SP 800-38D, RFC 8439 |
| Asymmetric (key encapsulation / encryption) | ML-KEM-512/768/1024, ML-KEM based hybrid encryption | FIPS 203 |
| Asymmetric (digital signature) | ML-DSA-44/65/87, SLH-DSA (12 parameter sets) | FIPS 204, FIPS 205 |

## Maven

Add the following dependency to the `<dependencies>` section of your `pom.xml`.

```xml
<dependency>
  <groupId>org.duckdns.hjow</groupId>
  <artifactId>jqrl</artifactId>
  <version>0.9.0</version>
</dependency>
```

## Usage examples

* All examples are written in Java 6 syntax. They do not use try-with-resources, lambdas, or the diamond operator.
* The examples were compiled with JDK 6 and verified by running them on JDK 6 and JDK 25.
* Exception handling is omitted. Each snippet is assumed to be inside a method that declares `throws Exception`.
* An `import` is shown only in the first example where the class appears.
* To represent byte arrays as strings, use `org.duckdns.hjow.jqrl.util.Hex` and `Base64Codec`.

### 0. Setup : registering the Provider

```java
import org.duckdns.hjow.jqrl.provider.JqrlProvider;

JqrlProvider.install();   // Call once when the program starts. Calling it multiple times is safe.
```

After registration, use the standard Java APIs with the Provider name `"JQRL"`.
However, `javax.crypto.Cipher` cannot be used on some JVMs, so `JqrlCipher`, which has the same set of methods, is also provided.

| Purpose | API | Oracle JDK (verified on 6, 7, 8) | OpenJDK family (verified on Azul Zulu 25, Microsoft OpenJDK 25) |
|---|---|---|---|
| Hashing, signatures, key generation and restoration | `MessageDigest`, `Signature`, `KeyPairGenerator`, `KeyFactory` | Available | Available |
| Symmetric encryption, hybrid encryption | `javax.crypto.Cipher` | **Not available** (unsigned JCE Providers are rejected) | Available |
| Symmetric encryption, hybrid encryption | `org.duckdns.hjow.jqrl.cipher.JqrlCipher` | Available | Available |

If you do not know which JVM your code will run on, use `JqrlCipher` for encryption. Details are in section 5 of [docs/SECURITY.md](docs/SECURITY.md).

### 1. One-way encryption (hashing)

#### SHA-3

```java
import java.security.MessageDigest;
import org.duckdns.hjow.jqrl.digest.KeccakDigest;
import org.duckdns.hjow.jqrl.util.Hex;

MessageDigest md = MessageDigest.getInstance("SHA3-256", "JQRL");   // SHA3-224, SHA3-384 and SHA3-512 are also available.
byte[] hash = md.digest("hello".getBytes("UTF-8"));
System.out.println(Hex.encode(hash));
// 3338be694f50c5f338814986cdf0686453a888b84f424d792af4b9202398f392

// You can also create one directly without registering the Provider.
MessageDigest md2 = new KeccakDigest.Sha3_256();
```

#### SHAKE (output of any length)

```java
import org.duckdns.hjow.jqrl.digest.Shake;

byte[] data = "hello".getBytes("UTF-8");
byte[] out = Shake.shake256(data, 64);       // 64-byte output

// Output can also be squeezed in parts. first followed by next equals out above.
Shake xof = Shake.shake256();
xof.update(data);
byte[] first = xof.squeeze(32);
byte[] next = xof.squeeze(32);
```

`MessageDigest.getInstance("SHAKE256", "JQRL")` can also be used. In that case the output is fixed at 64 bytes. (32 bytes for `SHAKE128`)

#### HMAC (message authentication code)

```java
import org.duckdns.hjow.jqrl.digest.Hmac;
import org.duckdns.hjow.jqrl.symmetric.SymmetricKeys;
import org.duckdns.hjow.jqrl.util.ConstantTime;

byte[] key = SymmetricKeys.randomBytes(32, null);          // Secret key shared by the sender and the receiver
byte[] message = "Order number 1234".getBytes("UTF-8");
byte[] tag = Hmac.mac("HmacSHA3-256", key, message);       // Sent along with the message.

// Receiver : recompute the tag and compare in constant time. (receivedTag is the tag received with the message)
boolean valid = ConstantTime.equals(Hmac.mac("HmacSHA3-256", key, message), receivedTag);
```

Algorithm names include `HmacSHA3-224/256/384/512`, `HmacSHA256`, and so on. To derive several keys from one key, use `Hkdf.derive`.

#### Password storage (PBKDF2)

```java
import org.duckdns.hjow.jqrl.digest.Pbkdf2;
import org.duckdns.hjow.jqrl.util.Zeroizer;

// Store : create a random salt per user, and store the salt together with the result.
byte[] salt = SymmetricKeys.randomBytes(16, null);
byte[] stored = Pbkdf2.derive("HmacSHA512", password, salt, 210000, 32);   // password is a char[]
Zeroizer.wipe(password);                                                  // Wipe the password when done.

// Verify : recompute with the same salt and iteration count, then compare. (input is the char[] the user entered)
byte[] computed = Pbkdf2.derive("HmacSHA512", input, salt, 210000, 32);
Zeroizer.wipe(input);
boolean match = ConstantTime.equals(computed, stored);
```

A larger iteration count makes brute-force attacks harder. Follow current recommendations (such as OWASP).

### 2. Two-way encryption (symmetric)

AES-256-GCM and ChaCha20-Poly1305 are provided. Both are AEAD schemes, which encrypt and also detect tampering (authentication tag).

#### JqrlCipher (all JVMs)

```java
import javax.crypto.SecretKey;
import org.duckdns.hjow.jqrl.cipher.JqrlCipher;
import org.duckdns.hjow.jqrl.spec.AeadParameterSpec;

byte[] plain = "Secret message".getBytes("UTF-8");
byte[] aad = "header-v1".getBytes("UTF-8");           // Additional authenticated data (optional). Not encrypted, only protected against tampering.
SecretKey key = SymmetricKeys.generateAesKey(null);   // AES-256 key (32 bytes)

// Encryption
JqrlCipher enc = JqrlCipher.getInstance("AES_256/GCM/NoPadding");
enc.init(JqrlCipher.ENCRYPT_MODE, key);               // The nonce (12 bytes) is generated randomly.
enc.updateAAD(aad);
byte[] sealed = enc.doFinal(plain);                   // ciphertext || authentication tag (16 bytes)
byte[] nonce = enc.getIV();                           // Not secret. Store or send it along with the ciphertext.

// Decryption
JqrlCipher dec = JqrlCipher.getInstance("AES_256/GCM/NoPadding");
dec.init(JqrlCipher.DECRYPT_MODE, key, new AeadParameterSpec(nonce, 128));   // 128 : tag length (bits)
dec.updateAAD(aad);
byte[] opened = dec.doFinal(sealed);                  // BadPaddingException if the ciphertext or aad was modified
```

* **ChaCha20-Poly1305**
  * The transformation name is `"ChaCha20-Poly1305"`, and the key is created with `SymmetricKeys.generateChaCha20Key(null)`. Everything else is the same.
  * In this library's pure Java implementation it is much faster than AES-256-GCM. Recommended for large data. ([docs/PERFORMANCE.md](docs/PERFORMANCE.md))
* **nonce** : Using the same nonce twice with the same key breaks security.
  * If no nonce is specified when encrypting, one is generated randomly, which is safe.
  * `JqrlCipher` prevents re-encrypting with the same key and nonce. To encrypt again with the same object, call `init` again.
* **Storing and restoring keys**
  * Take the 32 bytes out with `key.getEncoded()` and keep them.
  * To restore, create the key with `new SecretKeySpec(keyBytes, "AES")`.
  * The algorithm name must be `"AES"` for AES-256-GCM and `"ChaCha20"` for ChaCha20-Poly1305.

#### Password-based encryption

```java
import javax.crypto.spec.SecretKeySpec;

byte[] salt = SymmetricKeys.randomBytes(16, null);    // Store it with the ciphertext. When decrypting, rebuild the key with the same salt.
SecretKey key = new SecretKeySpec(Pbkdf2.derive("HmacSHA512", password, salt, 210000, 32), "AES");
Zeroizer.wipe(password);
// The rest is the same as the JqrlCipher example above.
```

#### javax.crypto.Cipher (OpenJDK family)

```java
import javax.crypto.Cipher;

Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding", "JQRL");   // "ChaCha20-Poly1305" is also available.
cipher.init(Cipher.ENCRYPT_MODE, key);
byte[] sealed = cipher.doFinal(plain);
byte[] nonce = cipher.getIV();

cipher.init(Cipher.DECRYPT_MODE, key, new AeadParameterSpec(nonce, 128));   // On Java 7 and later, GCMParameterSpec also works.
byte[] opened = cipher.doFinal(sealed);
```

On Oracle JDK, `Cipher.getInstance` throws `SecurityException: JCE cannot authenticate the provider JQRL`.

#### Byte array API

```java
import org.duckdns.hjow.jqrl.symmetric.AesGcm;

byte[] key = SymmetricKeys.randomBytes(32, null);
byte[] nonce = SymmetricKeys.randomBytes(12, null);       // Never use the same nonce twice with the same key.
AesGcm gcm = new AesGcm();                                // ChaCha20Poly1305 has the same methods.
byte[] sealed = gcm.encrypt(key, nonce, null, plain, 16);   // no aad (null), 16-byte tag
byte[] opened = gcm.decrypt(key, nonce, null, sealed, 16);  // TagMismatchException if modified
```

This API does not prevent nonce reuse. Nonce management is the caller's responsibility.

### 3. Asymmetric encryption (ML-KEM hybrid encryption)

ML-KEM is a key encapsulation mechanism (KEM), so it does not encrypt data directly.
JQRL's hybrid encryption works in the following order. The format is described in [docs/HYBRID_FORMAT.md](docs/HYBRID_FORMAT.md).

1. Encapsulate a shared secret with the recipient's public key.
2. Derive a key from the shared secret with HKDF.
3. Encrypt with AES-256-GCM or ChaCha20-Poly1305 using that key.

#### Generating a key pair

```java
import java.security.KeyPair;
import java.security.KeyPairGenerator;

KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-KEM-768", "JQRL");   // ML-KEM-512 and ML-KEM-1024 are also available.
KeyPair keyPair = kpg.generateKeyPair();
```

#### Encryption and decryption

```java
// Sender : encrypt with the recipient's public key.
JqrlCipher enc = JqrlCipher.getInstance("ML-KEM-768/AES-256-GCM");   // The second part can also be ChaCha20-Poly1305.
enc.init(JqrlCipher.ENCRYPT_MODE, keyPair.getPublic());
byte[] message = enc.doFinal(plain);         // For ML-KEM-768 it is 1108 bytes longer than the plaintext.

// Recipient : decrypt with their own private key.
JqrlCipher dec = JqrlCipher.getInstance("ML-KEM-768/AES-256-GCM");
dec.init(JqrlCipher.DECRYPT_MODE, keyPair.getPrivate());
byte[] opened = dec.doFinal(message);        // BadPaddingException if modified or if the key is wrong
```

* No nonce needs to be exchanged. Each message is encapsulated anew, so the same object can keep encrypting.
* Additional authenticated data can be supplied with `updateAAD`.
* On the OpenJDK family, it can also be used as `Cipher.getInstance("ML-KEM-768/AES-256-GCM/NoPadding", "JQRL")`.
* The same functionality is also provided as static methods.

```java
import org.duckdns.hjow.jqrl.hybrid.HybridEncryption;
import org.duckdns.hjow.jqrl.kem.MlKemPrivateKey;
import org.duckdns.hjow.jqrl.kem.MlKemPublicKey;

byte[] message = HybridEncryption.encrypt((MlKemPublicKey) keyPair.getPublic(),
        HybridEncryption.AEAD_CHACHA20_POLY1305, null, plain, null);    // no aad, default SecureRandom
byte[] opened = HybridEncryption.decrypt((MlKemPrivateKey) keyPair.getPrivate(), null, message);
```

#### Saving and loading keys (X.509 / PKCS#8 / PEM)

Public keys are encoded in X.509 format and private keys in PKCS#8 format. Signature keys in section 4 work the same way.

```java
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import org.duckdns.hjow.jqrl.asn1.Pem;

// Save : convert to PEM strings. The private key is not encrypted, so store it securely.
String publicPem = Pem.encode(Pem.LABEL_PUBLIC_KEY, keyPair.getPublic().getEncoded());
String privatePem = Pem.encode(Pem.LABEL_PRIVATE_KEY, keyPair.getPrivate().getEncoded());

// Load : for signature keys, change the KeyFactory name to "ML-DSA" or "SLH-DSA".
KeyFactory kf = KeyFactory.getInstance("ML-KEM", "JQRL");
PublicKey publicKey = kf.generatePublic(new X509EncodedKeySpec(Pem.decode(publicPem, Pem.LABEL_PUBLIC_KEY)));
PrivateKey privateKey = kf.generatePrivate(new PKCS8EncodedKeySpec(Pem.decode(privatePem, Pem.LABEL_PRIVATE_KEY)));
```

The key encodings for ML-KEM and ML-DSA are the same as those of the built-in implementations in JDK 24 and later, so each can read the other's keys.

#### Using the KEM directly (shared secret agreement)

```java
import org.duckdns.hjow.jqrl.digest.Hkdf;
import org.duckdns.hjow.jqrl.kem.JqrlKem;

JqrlKem kem = JqrlKem.getInstance("ML-KEM-768");

// Sender
JqrlKem.Encapsulated e = kem.newEncapsulator(keyPair.getPublic()).encapsulate();
SecretKey senderSecret = e.key();                  // Shared secret (32 bytes)
byte[] encapsulation = e.encapsulation();          // Sent to the recipient. (1088 bytes for ML-KEM-768)

// Recipient
SecretKey receiverSecret = kem.newDecapsulator(keyPair.getPrivate()).decapsulate(encapsulation);

// Do not use the shared secret as a key directly; derive purpose-specific keys with a KDF. (Both sides get the same value)
byte[] info = "my-app v1 session key".getBytes("UTF-8");
byte[] sessionKey = Hkdf.derive("HmacSHA3-256", null, receiverSecret.getEncoded(), info, 32);
```

`JqrlKem` has the same shape as Java 21's `javax.crypto.KEM`.

### 4. Digital signatures

#### ML-DSA

```java
import java.security.Signature;

KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-DSA-65", "JQRL");   // ML-DSA-44 and ML-DSA-87 are also available.
KeyPair keyPair = kpg.generateKeyPair();
byte[] message = "Contract body".getBytes("UTF-8");

// Sign
Signature signer = Signature.getInstance("ML-DSA-65", "JQRL");
signer.initSign(keyPair.getPrivate());
signer.update(message);
byte[] signature = signer.sign();            // An ML-DSA-65 signature is 3309 bytes

// Verify
Signature verifier = Signature.getInstance("ML-DSA-65", "JQRL");
verifier.initVerify(keyPair.getPublic());
verifier.update(message);
boolean valid = verifier.verify(signature);
```

* The name `"ML-DSA"` follows the parameter set of the key.
* Signing is hedged (mixes in random values) by default, so the signature differs each time, even for the same message.

#### Context strings, deterministic signatures, pre-hashing

Pass a `SignatureParameterSpec` to `Signature.setParameter`. The signer and the verifier must specify the same values.

```java
import org.duckdns.hjow.jqrl.spec.SignatureParameterSpec;

SignatureParameterSpec spec = SignatureParameterSpec.withContext("my-app/contract".getBytes("UTF-8"));

Signature signer = Signature.getInstance("ML-DSA-65", "JQRL");
signer.setParameter(spec);
signer.initSign(keyPair.getPrivate());
signer.update(message);
byte[] signature = signer.sign();

Signature verifier = Signature.getInstance("ML-DSA-65", "JQRL");
verifier.setParameter(spec);                 // Verification fails if the context differs.
verifier.initVerify(keyPair.getPublic());
verifier.update(message);
boolean valid = verifier.verify(signature);
```

| Factory | Meaning |
|---|---|
| `SignatureParameterSpec.withContext(byte[])` | Specifies a context string (0 to 255 bytes). Separates signatures made for different purposes. |
| `SignatureParameterSpec.deterministicSignature()` | Deterministic signature. The same key and message always produce the same signature. |
| `SignatureParameterSpec.preHashed("SHA3-512")` | Pre-hashing (HashML-DSA, HashSLH-DSA). `SHA-256`, `SHA-512`, `SHA3-256`, `SHAKE256`, etc. |
| `new SignatureParameterSpec(context, deterministic, preHash)` | Specifies all three of the above together. |

#### SLH-DSA (hash-based signature)

A conservative signature scheme whose security relies only on hash functions. Usage is the same as ML-DSA; only the name differs.

```java
KeyPair keyPair = KeyPairGenerator.getInstance("SLH-DSA-SHA2-128f", "JQRL").generateKeyPair();

Signature signer = Signature.getInstance("SLH-DSA-SHA2-128f", "JQRL");
signer.initSign(keyPair.getPrivate());
signer.update(message);
byte[] signature = signer.sign();            // 17088 bytes

Signature verifier = Signature.getInstance("SLH-DSA-SHA2-128f", "JQRL");
verifier.initVerify(keyPair.getPublic());
verifier.update(message);
boolean valid = verifier.verify(signature);
```

* There are 12 parameter sets: `SLH-DSA-{SHA2|SHAKE}-{128|192|256}{s|f}`.
* The `f` sets sign fast but produce large signatures. 128f is 17088 bytes.
* The `s` sets produce small signatures but signing takes several seconds. 128s is 7856 bytes. ([docs/PERFORMANCE.md](docs/PERFORMANCE.md))

### Cautions

* Engine objects such as `JqrlCipher`, `Signature`, `Shake`, and `Hmac` are not thread-safe. Create a separate one per thread.
  * Key objects are immutable and may be shared. ([docs/SECURITY.md](docs/SECURITY.md) section 4)
* The contents of private key and symmetric key objects can be wiped with `destroy()`.
  * Java cannot fully guarantee memory wiping or constant-time execution. The limitations are described in [docs/SECURITY.md](docs/SECURITY.md).
* This library has not undergone an external security audit.

## Build

### Required tools

| Tool | Required | Purpose |
|---|---|---|
| JDK 8 | Required | Running Maven, compiling (`-source 1.6 -target 1.6`), testing, javadoc checks, generating API docs |
| Maven 3.8 or later | Required | Building |
| JDK 6 | Optional | Strict compilation with JDK 6's `javac` (`compile-jdk6`), testing on JDK 6 (`test-jdk6`) |
| JDK 25 | Optional | Testing on JDK 25 (`test-jdk25`). Includes interoperability tests against the JDK's built-in SHA3, ML-KEM and ML-DSA. |

* The default build uses only the JDK 8 that runs Maven. Install the other JDKs only if you need them.
* The `javac` of JDK 12 and later does not support `-source 1.6`. That is why Maven is run with JDK 8.

### Commands

The examples below assume the Windows command prompt. Adjust the paths to your own environment.

```bat
set JAVA_HOME=C:\path\to\jdk1.8

rem Compile + test + build JAR, sources JAR and javadoc JAR + javadoc check
mvn clean verify

rem Generate API docs (output : target/site/apidocs)
mvn javadoc:javadoc
```

The output is created in the `target` folder.

| File | Contents |
|---|---|
| `jqrl-<version>.jar` | The library. The MANIFEST contains version information and `Automatic-Module-Name: org.duckdns.hjow.jqrl`. |
| `jqrl-<version>-sources.jar` | Sources |
| `jqrl-<version>-javadoc.jar` | API docs |

### Checking with other JDKs (optional)

JDK paths are not written in `pom.xml`. Each developer specifies them on the command line or in their own `settings.xml`.

| Profile | What it does | Property to set |
|---|---|---|
| `compile-jdk6` | Compiles with JDK 6's `javac`. Fails at compile time if classes or methods added in Java 7 or later are used. | `jdk6.home` |
| `test-jdk6` | Runs the tests on JDK 6. | `jdk6.home` |
| `test-jdk8` | Runs the tests on JDK 8. (When Maven is run with a different JDK) | `jdk8.home` |
| `test-jdk25` | Runs the tests on JDK 25. | `jdk25.home` |

```bat
rem Compile with JDK 6 and test on JDK 6.
mvn clean verify -P compile-jdk6,test-jdk6 -Djdk6.home="C:\path\to\jdk1.6"

rem Test on JDK 25.
mvn clean verify -P test-jdk25 -Djdk25.home="C:\path\to\jdk-25"

rem Test on any other JDK. Give the JDK path and that JDK's java.specification.version value.
mvn clean verify -Dtest.jdk.home="C:\path\to\jdk-21" -Dtest.java.spec=21
```

If specifying them every time is tedious, put the paths in your own `settings.xml` (such as `~/.m2/settings.xml`).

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
    <!-- To always compile with JDK 6, add the line below. -->
    <!-- <activeProfile>compile-jdk6</activeProfile> -->
  </activeProfiles>
</settings>
```

With this in place, giving only the profile names is enough, as in `mvn clean verify -P compile-jdk6,test-jdk6`.
If you use a profile without specifying the JDK path, the build stops at the `validate` phase and tells you which property is needed.

### Publishing to Maven Central

GPG signing and Central upload run only in the `release` profile. Regular builds (`mvn clean verify`) do not need GPG.

The following preparation is needed.
* Add a server with id `central` under `<servers>` in `settings.xml`, and enter the user token issued by the Central Portal.
* Create a GPG key and upload the public key to a key server.
  * If you have several keys, specify the signing key with the `gpg.keyname` property in a `settings.xml` profile.
  * If `gpg` is not on the PATH, specify the executable with the `gpg.executable` property.
* Releases are compiled with JDK 6's `javac` and tested on JDK 6 before upload, so `jdk6.home` must also be specified.

```bat
rem Build a signed bundle and upload it to the Central Portal. (autoPublish : published immediately once validation passes.)
mvn clean deploy -P release,compile-jdk6,test-jdk6 -Djdk6.home="C:\path\to\jdk1.6"

rem Only build the bundle (target/central-publishing/central-bundle.zip) for inspection, without uploading.
mvn clean deploy -P release,compile-jdk6,test-jdk6 -Djdk6.home="C:\path\to\jdk1.6" -DskipUpload=true
```

* The GPG passphrase is entered in the gpg-agent prompt.
* A version published to Central cannot be deleted or overwritten. Bump the version before publishing.

### What the build checks automatically

* **Java 6 compatibility**
  * In the default build, `PolicyTest` checks it.
    * It verifies that every class file is version 50 (Java 6).
    * It verifies that there are no references to `com.sun`, `sun.misc`, Spring, or major Java 7+ classes (such as `java.util.Objects`).
  * To reliably catch *methods* added in Java 7 or later, compile with the `compile-jdk6` profile. Always check with this profile before a release.
* **Missing javadoc** : In the `verify` phase, the `javac` of the JDK running Maven is run with `-Xdoclint:all/private` to check both main and test sources.
  * The build fails if any comment, including on private members, is missing, or if `@param` / `@return` / `@throws` is missing.
  * Missing comments on default constructors cannot be detected. So constructors are always written explicitly and documented.
* **JDK used for tests** : `RuntimeEnvironmentTest` verifies that the tests actually ran on the specified JDK.

### Notes for IDE users

* The latest Eclipse JDT and the VS Code Java extension do not support compiler compliance level 1.6. So the IDE may show the error "Compiling for Java version '1.6' is no longer supported".
* The reference for Java 6 compatibility is the Maven build result.

## License

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for copyright notices.
