# JQRL 하이브리드 비대칭 암호화 형식 (버전 1)

받는 사람의 ML-KEM 공개키로 데이터를 암호화하는 형식을 정의한다. 구현은 `org.duckdns.hjow.jqrl.hybrid.HybridEncryption` 이다.
이 형식은 KEM(ML-KEM), KDF(HKDF), AEAD(AES-256-GCM 또는 ChaCha20-Poly1305) 세 가지 표준 구성요소만 조합한 것이며, 새로운 암호 알고리즘을 만들지 않는다.
HPKE(RFC 9180) 기반 형식은 향후 검토 대상이다.

## 1. 암호문 메시지 형식

모든 정수 필드는 1바이트이다.

| 위치 | 길이 | 이름 | 값 |
|---|---|---|---|
| 0 | 1 | 버전 | `0x01` |
| 1 | 1 | KEM 번호 | `1` = ML-KEM-512, `2` = ML-KEM-768, `3` = ML-KEM-1024 |
| 2 | 1 | AEAD 번호 | `1` = AES-256-GCM, `2` = ChaCha20-Poly1305 |
| 3 | 1 | 예약 | `0x00` (0 이 아니면 거부한다) |
| 4 | 768 / 1088 / 1568 | KEM 암호문 | ML-KEM 암호문 (KEM 번호에 따라 결정) |
| 4 + KEM 암호문 길이 | 평문 길이 + 16 | AEAD 암호문 | 암호문 \|\| 인증 태그(16바이트) |

* 앞의 4바이트를 **헤더**라고 부른다.
* 전체 길이는 `평문 길이 + 4 + KEM 암호문 길이 + 16` 이다. (ML-KEM-768 이면 평문 + 1108 바이트)
* nonce 는 메시지에 싣지 않는다. 메시지마다 KEM 이 새로운 공유 비밀을 만들고, 거기에서 키와 nonce 를 유도하기 때문에 키와 nonce 를 재사용할 일이 없다.

## 2. 암호화 절차

입력 : 받는 사람의 ML-KEM 공개키 `ek`, 평문 `P`, 추가 인증 데이터 `A` (없으면 빈 값)

1. `(K, c) = ML-KEM.Encaps(ek)` : 32바이트 공유 비밀 `K` 와 KEM 암호문 `c` 를 얻는다. (FIPS 203)
2. 헤더 `H = 01 || KEM번호 || AEAD번호 || 00` 을 만든다.
3. 키와 nonce 를 유도한다.
   * `info = "JQRL-HYBRID-v1" || H || SHA3-256(ek)` (문자열은 ASCII 14바이트)
   * `OKM = HKDF-SHA3-256(salt = 없음, IKM = K, info = info, L = 44)` (RFC 5869. HMAC 은 HMAC-SHA3-256 이고, salt 가 없으면 32바이트 0 을 쓴다.)
   * `키 = OKM[0..32)`, `nonce = OKM[32..44)`
4. `S = AEAD.Encrypt(키, nonce, aad = H || A, P)` : `암호문 || 태그(16바이트)` 를 얻는다.
5. 메시지 = `H || c || S`

## 3. 복호화 절차

입력 : 받는 사람의 ML-KEM 개인키 `dk`, 메시지 `M`, 추가 인증 데이터 `A`

1. 길이가 `4 + KEM 암호문 길이 + 16` 이상이고, 버전이 `1`, KEM 번호가 `dk` 의 파라미터 셋과 같고, AEAD 번호가 알려진 값이고, 예약 바이트가 `0` 인지 확인한다. 하나라도 틀리면 거부한다.
2. `K = ML-KEM.Decaps(dk, c)` : 암호문이 변조되었으면 규격의 암묵적 거부(implicit rejection)에 따라 가짜 `K` 가 나온다. 예외는 나지 않는다.
3. 2절의 3번과 같이 키와 nonce 를 유도한다. (`ek` 는 `dk` 안에 들어 있다.)
4. `P = AEAD.Decrypt(키, nonce, aad = H || A, S)` : 태그가 맞지 않으면 거부한다. 2번에서 가짜 `K` 가 나왔다면 여기서 태그 검증이 실패한다.

모든 실패(길이, 헤더, 키 불일치, 변조, 추가 인증 데이터 불일치)는 같은 오류(`TagMismatchException`, `javax.crypto.BadPaddingException` 의 하위 클래스)로 알린다.

## 4. 설계 이유

* **헤더를 AEAD 의 추가 인증 데이터에 넣는다.** 알고리즘 번호를 바꿔치는 공격을 막는다.
* **info 에 받는 사람의 공개키 해시를 넣는다.** 다른 사람에게 가야 할 메시지가 이 사람에게 온 경우 키가 달라지게 한다.
* **KEM 암호문은 info 에 따로 넣지 않는다.** ML-KEM 의 공유 비밀 `K` 가 이미 암호문에 묶여 있다. (Fujisaki-Okamoto 변환)
* **nonce 를 유도한다.** 메시지마다 `K` 가 새로 정해지므로 같은 키로 두 번 암호화할 일이 없고, nonce 를 따로 보낼 필요가 없다.
* **발신자를 인증하지 않는다.** 이 형식은 받는 사람만 읽을 수 있게 하는 것(기밀성)과 변조 방지(무결성)를 제공하지만, 누가 보냈는지는 증명하지 않는다. 발신자 인증이 필요하면 ML-DSA 서명을 따로 붙인다.

## 5. `Cipher` 이름

| 이름 | 설명 |
|---|---|
| `ML-KEM-768/AES-256-GCM` | ML-KEM-768 키와 AES-256-GCM. `JqrlCipher` 에서 쓴다. |
| `ML-KEM-768/ChaCha20-Poly1305` | 같은 KEM 에 ChaCha20-Poly1305 를 쓴다. |
| `ML-KEM-512/...`, `ML-KEM-1024/...` | 해당 파라미터 셋의 키만 받는다. |
| `ML-KEM/...` | 키가 가진 파라미터 셋을 따른다. (복호화 쪽에 적합) |
| `ML-KEM-768/AES-256-GCM/NoPadding` | JDK 의 `Cipher.getInstance("...", "JQRL")` 용 이름. JDK 는 변환 이름이 1개 또는 3개 요소여야 해서 `/NoPadding` 을 붙였다. |

## 6. 키 인코딩

공개키는 X.509 `SubjectPublicKeyInfo`, 개인키는 PKCS#8 `PrivateKeyInfo` 이다. 알고리즘 식별자는 OID 만 있고 파라미터는 없다.

| 파라미터 셋 | OID |
|---|---|
| ML-KEM-512 | 2.16.840.1.101.3.4.4.1 |
| ML-KEM-768 | 2.16.840.1.101.3.4.4.2 |
| ML-KEM-1024 | 2.16.840.1.101.3.4.4.3 |

* 공개키의 `subjectPublicKey` 비트 문자열은 FIPS 203 의 캡슐화 키 `ek`(800 / 1184 / 1568 바이트) 그대로이다.
* 개인키의 `privateKey` 는 IETF LAMPS 의 `ML-KEM-PrivateKey` CHOICE 이다. `getEncoded()` 는 `expandedKey`(`OCTET STRING`, FIPS 203 의 `dk`)를 쓴다. JDK 24 이상이 만들고 읽는 형식이다.
  `seed`(`[0]` 64바이트)와 `both` 형식도 읽고 `encodeSeedForm()`, `encodeBothForm()` 으로 만들 수 있다. 단 JDK 25 는 `expandedKey` 형식만 읽는다.
