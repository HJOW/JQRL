/*
 * Copyright 2026 HJOW
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.duckdns.hjow.jqrl.digest;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Locale;

import org.duckdns.hjow.jqrl.util.Zeroizer;

/**
 * HMAC (RFC 2104) 구현이다. 해시로 SHA-3 (SHA3-224/256/384/512) 와 SHA-2 (SHA-224/256/384/512) 계열, SHA-1 을 쓸 수 있다.
 * <p>
 * {@code javax.crypto.Mac} 은 Oracle JDK 에서 코드서명 검사 대상이므로, 서명 없이 어디서나 쓸 수 있는 자체 API 로 제공한다.
 * </p>
 * <pre>
 * byte[] tag = Hmac.mac("HmacSHA3-256", key, data);          // 한 번에 계산
 *
 * Hmac hmac = Hmac.getInstance("HmacSHA3-512", key);          // 나눠서 계산
 * hmac.update(part1);
 * hmac.update(part2);
 * byte[] tag2 = hmac.doFinal();                               // 끝나면 같은 키로 다시 쓸 수 있는 상태가 된다.
 * hmac.destroy();                                             // 다 쓰면 키 관련 내부 값을 지운다.
 * </pre>
 * <p>
 * 알고리즘 이름은 {@code "HmacSHA3-256"}, {@code "HmacSHA256"}, {@code "SHA3-256"}, {@code "SHA-256"} 처럼
 * {@code Hmac} 접두사는 있어도 없어도 되고, 대소문자와 하이픈은 구분하지 않는다.
 * 태그 비교는 {@link org.duckdns.hjow.jqrl.util.ConstantTime#equals(byte[], byte[])} 로 한다.
 * 이 객체는 스레드에 안전하지 않다.
 * </p>
 */
public final class Hmac {

    /**
     * 안쪽 패딩 바이트이다.
     */
    private static final byte IPAD = 0x36;

    /**
     * 바깥쪽 패딩 바이트이다.
     */
    private static final byte OPAD = 0x5c;

    /**
     * 내부 해시이다.
     */
    private final MessageDigest digest;

    /**
     * 해시의 블록 크기(바이트)이다.
     */
    private final int blockSize;

    /**
     * 키를 블록 크기로 맞춘 뒤 안쪽 패딩과 XOR 한 값이다.
     */
    private final byte[] innerPad;

    /**
     * 키를 블록 크기로 맞춘 뒤 바깥쪽 패딩과 XOR 한 값이다.
     */
    private final byte[] outerPad;

    /**
     * 소거 여부이다.
     */
    private boolean destroyed;

    /**
     * 해시 객체와 블록 크기를 직접 지정해 만든다. 이름으로 만드는 {@link #getInstance(String, byte[])} 를 쓰는 편이 쉽다.
     *
     * @param digest 내부에서 쓸 해시 객체. 이 객체는 {@code Hmac} 이 소유하며 호출자가 따로 쓰면 안 된다.
     * @param blockSize 해시의 블록 크기(바이트). SHA-256 은 64, SHA-512 는 128, SHA3-256 은 136 이다.
     * @param key 키. 길이 제한은 없다. 내용은 복사하지 않고 내부 값을 계산한 뒤에는 쓰지 않는다.
     * @throws IllegalArgumentException 블록 크기가 1 미만이거나 키가 {@code null} 인 경우
     */
    public Hmac(MessageDigest digest, int blockSize, byte[] key) {
        if (blockSize < 1) {
            throw new IllegalArgumentException("블록 크기는 1 이상이어야 한다 : " + blockSize);
        }
        if (key == null) {
            throw new IllegalArgumentException("키가 null 이다.");
        }
        this.digest = digest;
        this.blockSize = blockSize;
        byte[] k = key;
        if (k.length > blockSize) {
            digest.reset();
            k = digest.digest(k);
        }
        this.innerPad = new byte[blockSize];
        this.outerPad = new byte[blockSize];
        for (int i = 0; i < blockSize; i++) {
            byte kb = i < k.length ? k[i] : 0;
            innerPad[i] = (byte) (kb ^ IPAD);
            outerPad[i] = (byte) (kb ^ OPAD);
        }
        if (k != key) {
            Zeroizer.wipe(k);
        }
        start();
    }

    /**
     * 이름으로 HMAC 객체를 만든다.
     *
     * @param algorithm 알고리즘 이름 (예 : {@code "HmacSHA3-256"}, {@code "HmacSHA256"})
     * @param key 키
     * @return 새 HMAC 객체
     * @throws NoSuchAlgorithmException 지원하지 않는 이름이거나 이 JDK 에 해당 해시가 없는 경우
     */
    public static Hmac getInstance(String algorithm, byte[] key) throws NoSuchAlgorithmException {
        String name = normalize(algorithm);
        MessageDigest md;
        if ("SHA3224".equals(name)) {
            md = new KeccakDigest.Sha3_224();
        } else if ("SHA3256".equals(name)) {
            md = new KeccakDigest.Sha3_256();
        } else if ("SHA3384".equals(name)) {
            md = new KeccakDigest.Sha3_384();
        } else if ("SHA3512".equals(name)) {
            md = new KeccakDigest.Sha3_512();
        } else if ("SHA1".equals(name)) {
            md = MessageDigest.getInstance("SHA-1");
        } else if ("SHA224".equals(name)) {
            md = MessageDigest.getInstance("SHA-224");
        } else if ("SHA256".equals(name)) {
            md = MessageDigest.getInstance("SHA-256");
        } else if ("SHA384".equals(name)) {
            md = MessageDigest.getInstance("SHA-384");
        } else if ("SHA512".equals(name)) {
            md = MessageDigest.getInstance("SHA-512");
        } else {
            throw new NoSuchAlgorithmException("지원하지 않는 HMAC 알고리즘이다 : " + algorithm);
        }
        return new Hmac(md, blockSizeOf(name, md), key);
    }

    /**
     * 한 번에 HMAC 값을 계산한다.
     *
     * @param algorithm 알고리즘 이름 (예 : {@code "HmacSHA3-256"})
     * @param key 키
     * @param data 인증할 데이터
     * @return HMAC 태그
     * @throws NoSuchAlgorithmException 지원하지 않는 알고리즘인 경우
     */
    public static byte[] mac(String algorithm, byte[] key, byte[] data) throws NoSuchAlgorithmException {
        Hmac hmac = getInstance(algorithm, key);
        try {
            hmac.update(data);
            return hmac.doFinal();
        } finally {
            hmac.destroy();
        }
    }

    /**
     * 알고리즘 이름에서 {@code Hmac} 접두사와 하이픈을 없애고 대문자로 바꾼다.
     *
     * @param algorithm 알고리즘 이름
     * @return 정규화한 이름 (예 : {@code "HmacSHA3-256"} 은 {@code "SHA3256"})
     * @throws NoSuchAlgorithmException 이름이 {@code null} 인 경우
     */
    private static String normalize(String algorithm) throws NoSuchAlgorithmException {
        if (algorithm == null) {
            throw new NoSuchAlgorithmException("알고리즘 이름이 null 이다.");
        }
        String name = algorithm.toUpperCase(Locale.ENGLISH).replace("-", "");
        if (name.startsWith("HMAC")) {
            name = name.substring(4);
        }
        return name;
    }

    /**
     * 해시의 블록 크기를 정한다.
     *
     * @param name 정규화한 해시 이름
     * @param md 해시 객체
     * @return 블록 크기(바이트)
     */
    private static int blockSizeOf(String name, MessageDigest md) {
        if (md instanceof KeccakDigest) {
            return ((KeccakDigest) md).getRate();
        }
        if ("SHA384".equals(name) || "SHA512".equals(name)) {
            return 128;
        }
        return 64;
    }

    /**
     * 내부 해시를 처음 상태로 돌리고 안쪽 패딩을 먼저 넣는다.
     */
    private void start() {
        digest.reset();
        digest.update(innerPad, 0, blockSize);
    }

    /**
     * 소거되었으면 예외를 던진다.
     *
     * @throws IllegalStateException 소거된 객체인 경우
     */
    private void checkAlive() {
        if (destroyed) {
            throw new IllegalStateException("이미 소거된 HMAC 객체이다.");
        }
    }

    /**
     * 태그의 길이를 알려 준다.
     *
     * @return 태그 길이(바이트). 내부 해시의 출력 길이와 같다.
     */
    public int getMacLength() {
        return digest.getDigestLength();
    }

    /**
     * 바이트 하나를 입력한다.
     *
     * @param b 입력 바이트
     */
    public void update(byte b) {
        checkAlive();
        digest.update(b);
    }

    /**
     * 바이트 배열 전체를 입력한다.
     *
     * @param data 입력 데이터
     */
    public void update(byte[] data) {
        checkAlive();
        digest.update(data, 0, data.length);
    }

    /**
     * 바이트 배열의 구간을 입력한다.
     *
     * @param data 입력 데이터
     * @param offset 시작 위치
     * @param length 길이
     */
    public void update(byte[] data, int offset, int length) {
        checkAlive();
        digest.update(data, offset, length);
    }

    /**
     * 태그를 완성해 반환한다. 반환한 뒤에는 같은 키로 새 메시지를 시작할 수 있는 상태로 돌아간다.
     *
     * @return HMAC 태그
     */
    public byte[] doFinal() {
        checkAlive();
        byte[] inner = digest.digest();
        digest.reset();
        digest.update(outerPad, 0, blockSize);
        digest.update(inner, 0, inner.length);
        byte[] tag = digest.digest();
        Zeroizer.wipe(inner);
        start();
        return tag;
    }

    /**
     * 데이터를 마지막으로 입력하고 태그를 완성한다.
     *
     * @param data 마지막 입력 데이터
     * @return HMAC 태그
     */
    public byte[] doFinal(byte[] data) {
        update(data);
        return doFinal();
    }

    /**
     * 입력 중이던 내용을 버리고 같은 키로 새 메시지를 시작한다.
     */
    public void reset() {
        checkAlive();
        start();
    }

    /**
     * 키에서 만든 내부 값을 0 으로 덮어쓴다. 이후에는 이 객체를 쓸 수 없다. 여러 번 불러도 안전하다.
     */
    public void destroy() {
        Zeroizer.wipe(innerPad);
        Zeroizer.wipe(outerPad);
        digest.reset();
        destroyed = true;
    }

    /**
     * 소거되었는지 알려 준다.
     *
     * @return {@link #destroy()} 가 불렸으면 {@code true}
     */
    public boolean isDestroyed() {
        return destroyed;
    }
}
