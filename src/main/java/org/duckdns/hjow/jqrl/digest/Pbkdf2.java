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

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.Charset;
import java.security.NoSuchAlgorithmException;

import org.duckdns.hjow.jqrl.util.Bytes;
import org.duckdns.hjow.jqrl.util.Zeroizer;

/**
 * PBKDF2 (RFC 8018) 이다. 패스워드에서 키를 유도한다. 내부 함수는 {@link Hmac} 이므로 SHA-3 와 SHA-2 계열을 쓸 수 있다.
 * <pre>
 * byte[] salt = SymmetricKeys.randomBytes(16, null);
 * byte[] key = Pbkdf2.derive("HmacSHA512", password, salt, 210000, 32);   // password 는 char[]
 * </pre>
 * <p>
 * 반복 횟수는 클수록 무차별 대입 공격이 어려워진다. 해시 알고리즘별 권장값은 OWASP 등의 최신 권고를 따른다.
 * (예 : HMAC-SHA-512 는 21만 회 이상) 솔트는 사용자마다 무작위로 만들어 16바이트 이상을 쓴다.
 * 패스워드를 {@code char[]} 로 받는 이유는 사용 후 {@link Zeroizer#wipe(char[])} 로 지우기 위해서이다.
 * </p>
 */
public final class Pbkdf2 {

    /**
     * 인스턴스를 만들 수 없다. 정적 메소드만 쓴다.
     */
    private Pbkdf2() {
    }

    /**
     * 문자 배열 패스워드로 키를 유도한다. 패스워드는 UTF-8 로 바꾸어 쓴다. 바꾼 바이트는 계산 뒤에 지우지만,
     * 인자로 준 {@code char[]} 는 호출자가 지워야 한다.
     *
     * @param algorithm HMAC 알고리즘 이름 (예 : {@code "HmacSHA512"}, {@code "HmacSHA3-256"})
     * @param password 패스워드
     * @param salt 솔트
     * @param iterations 반복 횟수 (1 이상)
     * @param keyLength 만들 키 길이(바이트, 1 이상)
     * @return 유도한 키
     * @throws NoSuchAlgorithmException 지원하지 않는 알고리즘인 경우
     * @throws IllegalArgumentException 반복 횟수나 키 길이가 올바르지 않은 경우
     */
    public static byte[] derive(String algorithm, char[] password, byte[] salt, int iterations, int keyLength)
            throws NoSuchAlgorithmException {
        ByteBuffer encoded = Charset.forName("UTF-8").encode(CharBuffer.wrap(password));
        byte[] bytes = new byte[encoded.remaining()];
        encoded.get(bytes);
        if (encoded.hasArray()) {
            Zeroizer.wipe(encoded.array());
        }
        try {
            return derive(algorithm, bytes, salt, iterations, keyLength);
        } finally {
            Zeroizer.wipe(bytes);
        }
    }

    /**
     * 바이트 배열 패스워드로 키를 유도한다.
     *
     * @param algorithm HMAC 알고리즘 이름
     * @param password 패스워드 바이트
     * @param salt 솔트
     * @param iterations 반복 횟수 (1 이상)
     * @param keyLength 만들 키 길이(바이트, 1 이상)
     * @return 유도한 키
     * @throws NoSuchAlgorithmException 지원하지 않는 알고리즘인 경우
     * @throws IllegalArgumentException 반복 횟수나 키 길이가 올바르지 않은 경우
     */
    public static byte[] derive(String algorithm, byte[] password, byte[] salt, int iterations, int keyLength)
            throws NoSuchAlgorithmException {
        if (iterations < 1) {
            throw new IllegalArgumentException("반복 횟수는 1 이상이어야 한다 : " + iterations);
        }
        if (keyLength < 1) {
            throw new IllegalArgumentException("키 길이는 1 이상이어야 한다 : " + keyLength);
        }
        Hmac hmac = Hmac.getInstance(algorithm, password);
        try {
            int hashLength = hmac.getMacLength();
            byte[] out = new byte[keyLength];
            int blocks = (keyLength + hashLength - 1) / hashLength;
            for (int block = 1; block <= blocks; block++) {
                hmac.update(salt);
                hmac.update(Bytes.intToBigEndian(block));
                byte[] u = hmac.doFinal();
                byte[] t = u.clone();
                for (int j = 1; j < iterations; j++) {
                    u = hmac.doFinal(u);
                    for (int k = 0; k < t.length; k++) {
                        t[k] ^= u[k];
                    }
                }
                int offset = (block - 1) * hashLength;
                System.arraycopy(t, 0, out, offset, Math.min(hashLength, keyLength - offset));
                Zeroizer.wipe(u);
                Zeroizer.wipe(t);
            }
            return out;
        } finally {
            hmac.destroy();
        }
    }
}
