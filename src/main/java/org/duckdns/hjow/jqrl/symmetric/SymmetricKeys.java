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

import java.security.SecureRandom;

import org.duckdns.hjow.jqrl.key.JqrlSecretKey;
import org.duckdns.hjow.jqrl.util.Zeroizer;

/**
 * 대칭 키와 nonce 를 만드는 유틸이다. 난수는 {@link SecureRandom} 으로만 만든다.
 * <pre>
 * JqrlSecretKey aesKey = SymmetricKeys.generateAesKey(null);          // null 이면 새 SecureRandom 을 쓴다.
 * JqrlSecretKey chachaKey = SymmetricKeys.generateChaCha20Key(random);
 * byte[] nonce = SymmetricKeys.randomBytes(12, random);
 * </pre>
 */
public final class SymmetricKeys {

    /**
     * AES 키의 알고리즘 이름이다. JDK 의 이름과 같다.
     */
    public static final String ALGORITHM_AES = "AES";

    /**
     * ChaCha20 키의 알고리즘 이름이다. JDK 의 이름과 같다.
     */
    public static final String ALGORITHM_CHACHA20 = "ChaCha20";

    /**
     * 인스턴스를 만들 수 없다. 정적 메소드만 쓴다.
     */
    private SymmetricKeys() {
    }

    /**
     * 무작위 바이트 배열을 만든다.
     *
     * @param length 길이(바이트). 0 이상이어야 한다.
     * @param random 난수 발생기. {@code null} 이면 새 {@link SecureRandom} 을 쓴다.
     * @return 무작위 바이트
     * @throws IllegalArgumentException 길이가 음수인 경우
     */
    public static byte[] randomBytes(int length, SecureRandom random) {
        if (length < 0) {
            throw new IllegalArgumentException("길이는 0 이상이어야 한다 : " + length);
        }
        byte[] out = new byte[length];
        (random == null ? new SecureRandom() : random).nextBytes(out);
        return out;
    }

    /**
     * AES-256 키를 만든다.
     *
     * @param random 난수 발생기. {@code null} 이면 새 {@link SecureRandom} 을 쓴다.
     * @return 알고리즘 이름이 {@code "AES"} 인 32바이트 키
     */
    public static JqrlSecretKey generateAesKey(SecureRandom random) {
        byte[] bytes = randomBytes(AesGcm.KEY_LENGTH, random);
        try {
            return new JqrlSecretKey(ALGORITHM_AES, bytes);
        } finally {
            Zeroizer.wipe(bytes);
        }
    }

    /**
     * ChaCha20-Poly1305 용 256비트 키를 만든다.
     *
     * @param random 난수 발생기. {@code null} 이면 새 {@link SecureRandom} 을 쓴다.
     * @return 알고리즘 이름이 {@code "ChaCha20"} 인 32바이트 키
     */
    public static JqrlSecretKey generateChaCha20Key(SecureRandom random) {
        byte[] bytes = randomBytes(ChaCha20Poly1305.KEY_LENGTH, random);
        try {
            return new JqrlSecretKey(ALGORITHM_CHACHA20, bytes);
        } finally {
            Zeroizer.wipe(bytes);
        }
    }
}
