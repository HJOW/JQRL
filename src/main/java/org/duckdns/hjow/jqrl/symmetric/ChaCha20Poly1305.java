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
 * ChaCha20-Poly1305 AEAD 이다. (RFC 8439 의 2.8절) 키는 32바이트, nonce 는 12바이트, 태그는 16바이트로 고정이다.
 * <p>
 * 같은 키로 같은 nonce 를 두 번 쓰면 안 된다. 무작위 12바이트 nonce 를 쓸 때는 한 키로 2^32 번 이하만 암호화한다.
 * 복호화는 태그를 상수 시간으로 비교하고, 맞을 때만 평문을 돌려준다.
 * 이 클래스는 상태가 없으므로 한 객체를 여러 스레드가 같이 써도 된다.
 * </p>
 * <pre>
 * ChaCha20Poly1305 aead = new ChaCha20Poly1305();
 * byte[] sealed = aead.encrypt(key, nonce, aad, plaintext, 16);   // 암호문 || 태그
 * byte[] plain  = aead.decrypt(key, nonce, aad, sealed, 16);      // 변조되면 TagMismatchException
 * </pre>
 */
public final class ChaCha20Poly1305 implements Aead {

    /**
     * 키 길이(바이트)이다.
     */
    public static final int KEY_LENGTH = 32;

    /**
     * nonce 길이(바이트)이다.
     */
    public static final int NONCE_LENGTH = 12;

    /**
     * 태그 길이(바이트)이다.
     */
    public static final int TAG_LENGTH = 16;

    /**
     * ChaCha20-Poly1305 객체를 만든다.
     */
    public ChaCha20Poly1305() {
    }

    /**
     * {@inheritDoc}
     *
     * @return {@code "ChaCha20-Poly1305"}
     */
    public String getName() {
        return "ChaCha20-Poly1305";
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
     * @return 12 이면 {@code true}
     */
    public boolean isValidNonceLength(int length) {
        return length == NONCE_LENGTH;
    }

    /**
     * {@inheritDoc}
     *
     * @param length 태그 길이(바이트)
     * @return 16 이면 {@code true}
     */
    public boolean isValidTagLength(int length) {
        return length == TAG_LENGTH;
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
        byte[] out = new byte[plaintext.length + TAG_LENGTH];
        ChaCha20.xor(key, nonce, 1, plaintext, 0, plaintext.length, out, 0);
        byte[] tag = tag(key, nonce, aadBytes, out, plaintext.length);
        System.arraycopy(tag, 0, out, plaintext.length, TAG_LENGTH);
        Zeroizer.wipe(tag);
        return out;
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
        if (sealed.length < TAG_LENGTH) {
            throw new TagMismatchException();
        }
        int dataLength = sealed.length - TAG_LENGTH;
        byte[] aadBytes = aad == null ? Bytes.EMPTY : aad;
        byte[] expected = tag(key, nonce, aadBytes, sealed, dataLength);
        boolean ok = ConstantTime.equals(expected, 0, sealed, dataLength, TAG_LENGTH);
        Zeroizer.wipe(expected);
        if (!ok) {
            throw new TagMismatchException();
        }
        byte[] plain = new byte[dataLength];
        ChaCha20.xor(key, nonce, 1, sealed, 0, dataLength, plain, 0);
        return plain;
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
            throw new IllegalArgumentException("ChaCha20-Poly1305 키는 32바이트여야 한다.");
        }
        if (nonce == null || nonce.length != NONCE_LENGTH) {
            throw new IllegalArgumentException("ChaCha20-Poly1305 nonce 는 12바이트여야 한다.");
        }
        if (tagLength != TAG_LENGTH) {
            throw new IllegalArgumentException("ChaCha20-Poly1305 태그 길이는 16바이트이다 : " + tagLength);
        }
    }

    /**
     * 인증 태그를 계산한다. 일회용 Poly1305 키는 카운터 0 의 ChaCha20 블록에서 얻는다.
     *
     * @param key 키
     * @param nonce nonce
     * @param aad 추가 인증 데이터
     * @param cipher 암호문이 들어 있는 배열 (앞 {@code cipherLength} 바이트)
     * @param cipherLength 암호문 길이
     * @return 16바이트 태그
     */
    private static byte[] tag(byte[] key, byte[] nonce, byte[] aad, byte[] cipher, int cipherLength) {
        byte[] block = new byte[ChaCha20.BLOCK_SIZE];
        ChaCha20.block(key, nonce, 0, block);
        byte[] oneTimeKey = new byte[32];
        System.arraycopy(block, 0, oneTimeKey, 0, 32);
        Zeroizer.wipe(block);
        Poly1305 poly = new Poly1305(oneTimeKey);
        Zeroizer.wipe(oneTimeKey);
        byte[] zeros = new byte[16];
        poly.update(aad, 0, aad.length);
        poly.update(zeros, 0, (16 - aad.length % 16) % 16);
        poly.update(cipher, 0, cipherLength);
        poly.update(zeros, 0, (16 - cipherLength % 16) % 16);
        byte[] lengths = new byte[16];
        Bytes.longToLittleEndian(aad.length, lengths, 0);
        Bytes.longToLittleEndian(cipherLength, lengths, 8);
        poly.update(lengths, 0, 16);
        return poly.finish();
    }
}
