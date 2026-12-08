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

/**
 * 인증된 암호화(AEAD, Authenticated Encryption with Associated Data) 알고리즘의 공통 인터페이스이다.
 * <p>
 * 암호화하면 {@code 암호문 || 태그} 가 나오고, 복호화는 태그를 검증한 뒤에만 평문을 돌려준다.
 * 같은 키와 nonce 를 두 번 이상 암호화에 쓰면 안전성이 깨진다. nonce 는 매번 새로 만들어야 한다.
 * </p>
 * <pre>
 * Aead aead = new AesGcm();
 * byte[] key   = SymmetricKeys.randomBytes(aead.getKeyLength(), null);
 * byte[] nonce = SymmetricKeys.randomBytes(aead.getDefaultNonceLength(), null);
 * byte[] sealed = aead.encrypt(key, nonce, aad, plaintext, aead.getDefaultTagLength());
 * byte[] opened = aead.decrypt(key, nonce, aad, sealed, aead.getDefaultTagLength());   // 변조되면 예외
 * </pre>
 */
public interface Aead {

    /**
     * 알고리즘 이름을 알려 준다.
     *
     * @return 이름 (예 : {@code "AES-256-GCM"})
     */
    String getName();

    /**
     * 키 길이를 알려 준다.
     *
     * @return 키 길이(바이트)
     */
    int getKeyLength();

    /**
     * 권장 nonce 길이를 알려 준다.
     *
     * @return nonce 길이(바이트). 두 알고리즘 모두 12 이다.
     */
    int getDefaultNonceLength();

    /**
     * 기본 태그 길이를 알려 준다.
     *
     * @return 태그 길이(바이트). 두 알고리즘 모두 16 이다.
     */
    int getDefaultTagLength();

    /**
     * 쓸 수 있는 nonce 길이인지 확인한다.
     *
     * @param length nonce 길이(바이트)
     * @return 쓸 수 있으면 {@code true}
     */
    boolean isValidNonceLength(int length);

    /**
     * 쓸 수 있는 태그 길이인지 확인한다.
     *
     * @param length 태그 길이(바이트)
     * @return 쓸 수 있으면 {@code true}
     */
    boolean isValidTagLength(int length);

    /**
     * 암호화한다.
     *
     * @param key 키 ({@link #getKeyLength()} 바이트)
     * @param nonce nonce. 같은 키로 두 번 쓰면 안 된다.
     * @param aad 추가 인증 데이터(암호화하지 않고 인증만 한다). {@code null} 이면 빈 값이다.
     * @param plaintext 평문
     * @param tagLength 태그 길이(바이트)
     * @return {@code 암호문 || 태그} (길이는 평문 길이 + 태그 길이)
     * @throws IllegalArgumentException 키, nonce, 태그 길이가 올바르지 않은 경우
     */
    byte[] encrypt(byte[] key, byte[] nonce, byte[] aad, byte[] plaintext, int tagLength);

    /**
     * 태그를 검증하고 복호화한다.
     *
     * @param key 키
     * @param nonce 암호화할 때 쓴 nonce
     * @param aad 암호화할 때 쓴 추가 인증 데이터
     * @param sealed {@code 암호문 || 태그}
     * @param tagLength 태그 길이(바이트)
     * @return 평문
     * @throws TagMismatchException 태그가 맞지 않거나(변조, 잘못된 키, 잘못된 nonce 나 aad) 입력이 태그보다 짧은 경우.
     *         이 경우 평문은 돌려주지 않는다.
     * @throws IllegalArgumentException 키, nonce, 태그 길이가 올바르지 않은 경우
     */
    byte[] decrypt(byte[] key, byte[] nonce, byte[] aad, byte[] sealed, int tagLength) throws TagMismatchException;
}
