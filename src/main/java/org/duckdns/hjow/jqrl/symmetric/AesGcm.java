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
package org.duckdns.hjow.jqrl.symmetric;

import org.duckdns.hjow.jqrl.util.Bytes;
import org.duckdns.hjow.jqrl.util.ConstantTime;
import org.duckdns.hjow.jqrl.util.Zeroizer;

/**
 * AES-256-GCM 이다. (NIST SP 800-38D) 256비트 키만 받는다.
 * <p>
 * nonce 는 12바이트를 권장하며, 1바이트 이상이면 다른 길이도 쓸 수 있다. (12바이트가 아니면 GHASH 로 카운터를 유도한다.)
 * 태그는 12~16바이트(기본 16)를 쓸 수 있다. 짧은 태그는 위조 가능성이 커지므로 16바이트를 권장한다.
 * </p>
 * <p>
 * 같은 키로 같은 nonce 를 두 번 쓰면 안 된다. 무작위 12바이트 nonce 를 쓸 때는 한 키로 2^32 번 이하만 암호화한다.
 * 복호화는 태그를 상수 시간으로 비교하고, 맞을 때만 평문을 돌려준다.
 * 이 클래스는 상태가 없으므로 한 객체를 여러 스레드가 같이 써도 된다.
 * </p>
 * <pre>
 * AesGcm gcm = new AesGcm();
 * byte[] sealed = gcm.encrypt(key, nonce, aad, plaintext, 16);   // 암호문 || 태그
 * byte[] plain  = gcm.decrypt(key, nonce, aad, sealed, 16);      // 변조되면 TagMismatchException
 * </pre>
 */
public final class AesGcm implements Aead {

    /**
     * 키 길이(바이트)이다.
     */
    public static final int KEY_LENGTH = 32;

    /**
     * 권장 nonce 길이(바이트)이다.
     */
    public static final int NONCE_LENGTH = 12;

    /**
     * 기본 태그 길이(바이트)이다.
     */
    public static final int TAG_LENGTH = 16;

    /**
     * 허용하는 가장 짧은 태그 길이(바이트)이다.
     */
    private static final int MIN_TAG_LENGTH = 12;

    /**
     * AES-256-GCM 객체를 만든다.
     */
    public AesGcm() {
    }

    /**
     * {@inheritDoc}
     *
     * @return {@code "AES-256-GCM"}
     */
    public String getName() {
        return "AES-256-GCM";
    }

    /**
     * {@inheritDoc}
     *
     * @return 32
     */
    public int getKeyLength() {
        return KEY_LENGTH;
    }

    /**
     * {@inheritDoc}
     *
     * @return 12
     */
    public int getDefaultNonceLength() {
        return NONCE_LENGTH;
    }

    /**
     * {@inheritDoc}
     *
     * @return 16
     */
    public int getDefaultTagLength() {
        return TAG_LENGTH;
    }

    /**
     * {@inheritDoc}
     *
     * @param length nonce 길이(바이트)
     * @return 1 이상이면 {@code true}
     */
    public boolean isValidNonceLength(int length) {
        return length >= 1;
    }

    /**
     * {@inheritDoc}
     *
     * @param length 태그 길이(바이트)
     * @return 12 이상 16 이하이면 {@code true}
     */
    public boolean isValidTagLength(int length) {
        return length >= MIN_TAG_LENGTH && length <= TAG_LENGTH;
    }

    /**
     * {@inheritDoc}
     *
     * @param key {@inheritDoc}
     * @param nonce {@inheritDoc}
     * @param aad {@inheritDoc}
     * @param plaintext {@inheritDoc}
     * @param tagLength {@inheritDoc}
     * @return {@inheritDoc}
     */
    public byte[] encrypt(byte[] key, byte[] nonce, byte[] aad, byte[] plaintext, int tagLength) {
        check(key, nonce, tagLength);
        byte[] aadBytes = aad == null ? Bytes.EMPTY : aad;
        AesEngine aes = new AesEngine(key);
        try {
            byte[] h = new byte[16];
            aes.encryptBlock(h, 0, h, 0);
            byte[] counter0 = initialCounter(aes, h, nonce);
            byte[] out = new byte[plaintext.length + tagLength];
            ctr(aes, counter0, plaintext, out);
            byte[] tag = tag(aes, h, counter0, aadBytes, out, plaintext.length);
            System.arraycopy(tag, 0, out, plaintext.length, tagLength);
            Zeroizer.wipe(h);
            Zeroizer.wipe(tag);
            return out;
        } finally {
            aes.destroy();
        }
    }

    /**
     * {@inheritDoc}
     *
     * @param key {@inheritDoc}
     * @param nonce {@inheritDoc}
     * @param aad {@inheritDoc}
     * @param sealed {@inheritDoc}
     * @param tagLength {@inheritDoc}
     * @return {@inheritDoc}
     * @throws TagMismatchException {@inheritDoc}
     */
    public byte[] decrypt(byte[] key, byte[] nonce, byte[] aad, byte[] sealed, int tagLength)
            throws TagMismatchException {
        check(key, nonce, tagLength);
        if (sealed.length < tagLength) {
            throw new TagMismatchException();
        }
        int dataLength = sealed.length - tagLength;
        byte[] aadBytes = aad == null ? Bytes.EMPTY : aad;
        AesEngine aes = new AesEngine(key);
        try {
            byte[] h = new byte[16];
            aes.encryptBlock(h, 0, h, 0);
            byte[] counter0 = initialCounter(aes, h, nonce);
            byte[] expected = tag(aes, h, counter0, aadBytes, sealed, dataLength);
            boolean ok = ConstantTime.equals(expected, 0, sealed, dataLength, tagLength);
            Zeroizer.wipe(h);
            Zeroizer.wipe(expected);
            if (!ok) {
                throw new TagMismatchException();
            }
            byte[] plain = new byte[dataLength];
            ctr(aes, counter0, java.util.Arrays.copyOf(sealed, dataLength), plain);
            return plain;
        } finally {
            aes.destroy();
        }
    }

    /**
     * 인자를 검사한다.
     *
     * @param key 키
     * @param nonce nonce
     * @param tagLength 태그 길이
     * @throws IllegalArgumentException 올바르지 않은 경우
     */
    private void check(byte[] key, byte[] nonce, int tagLength) {
        if (key == null || key.length != KEY_LENGTH) {
            throw new IllegalArgumentException("AES-256-GCM 키는 32바이트여야 한다.");
        }
        if (nonce == null || !isValidNonceLength(nonce.length)) {
            throw new IllegalArgumentException("nonce 는 1바이트 이상이어야 한다.");
        }
        if (!isValidTagLength(tagLength)) {
            throw new IllegalArgumentException("태그 길이는 12 이상 16 이하여야 한다 : " + tagLength);
        }
    }

    /**
     * 초기 카운터 블록 J0 를 만든다.
     *
     * @param aes AES 엔진
     * @param h 해시 키 H
     * @param nonce nonce
     * @return 16바이트 J0
     */
    private static byte[] initialCounter(AesEngine aes, byte[] h, byte[] nonce) {
        byte[] j0 = new byte[16];
        if (nonce.length == NONCE_LENGTH) {
            System.arraycopy(nonce, 0, j0, 0, NONCE_LENGTH);
            j0[15] = 1;
        } else {
            GHash ghash = new GHash(h);
            ghash.update(nonce, 0, nonce.length);
            j0 = ghash.finish(0, nonce.length);
        }
        return j0;
    }

    /**
     * CTR 모드로 암호화(또는 복호화)한다. 카운터는 J0 에서 하나 더한 값에서 시작하며 마지막 32비트만 증가한다.
     *
     * @param aes AES 엔진
     * @param counter0 J0
     * @param in 입력
     * @param out 출력 (입력 길이 이상이어야 하며 앞에서부터 쓴다)
     */
    private static void ctr(AesEngine aes, byte[] counter0, byte[] in, byte[] out) {
        byte[] counter = counter0.clone();
        byte[] stream = new byte[16];
        int pos = 0;
        while (pos < in.length) {
            increment(counter);
            aes.encryptBlock(counter, 0, stream, 0);
            int n = Math.min(16, in.length - pos);
            for (int i = 0; i < n; i++) {
                out[pos + i] = (byte) (in[pos + i] ^ stream[i]);
            }
            pos += n;
        }
        Zeroizer.wipe(stream);
        Zeroizer.wipe(counter);
    }

    /**
     * 카운터 블록의 마지막 32비트를 1 증가시킨다. (2^32 에서 되돌아간다.)
     *
     * @param counter 16바이트 카운터. 제자리에서 바뀐다.
     */
    private static void increment(byte[] counter) {
        int value = Bytes.bigEndianToInt(counter, 12) + 1;
        Bytes.intToBigEndian(value, counter, 12);
    }

    /**
     * 인증 태그 전체(16바이트)를 계산한다.
     *
     * @param aes AES 엔진
     * @param h 해시 키 H
     * @param counter0 J0
     * @param aad 추가 인증 데이터
     * @param cipher 암호문이 들어 있는 배열 (앞 {@code cipherLength} 바이트)
     * @param cipherLength 암호문 길이
     * @return 16바이트 태그
     */
    private static byte[] tag(AesEngine aes, byte[] h, byte[] counter0, byte[] aad, byte[] cipher, int cipherLength) {
        GHash ghash = new GHash(h);
        ghash.update(aad, 0, aad.length);
        ghash.update(cipher, 0, cipherLength);
        byte[] s = ghash.finish(aad.length, cipherLength);
        byte[] mask = new byte[16];
        aes.encryptBlock(counter0, 0, mask, 0);
        for (int i = 0; i < 16; i++) {
            s[i] ^= mask[i];
        }
        Zeroizer.wipe(mask);
        return s;
    }
}
