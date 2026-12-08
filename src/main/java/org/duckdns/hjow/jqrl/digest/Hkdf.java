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

import java.security.NoSuchAlgorithmException;

import org.duckdns.hjow.jqrl.util.Zeroizer;

/**
 * HKDF (RFC 5869) 구현이다. 키 재료에서 필요한 길이의 키를 뽑아낸다.
 * <p>
 * 두 단계로 이루어진다. {@link #extract(String, byte[], byte[])} 가 입력 키 재료(IKM)에서 의사난수 키(PRK)를 만들고,
 * {@link #expand(String, byte[], byte[], int)} 가 PRK 에서 원하는 길이의 출력 키 재료(OKM)를 만든다.
 * 둘을 합친 {@link #derive(String, byte[], byte[], byte[], int)} 를 쓰면 편하다.
 * </p>
 * <pre>
 * byte[] key = Hkdf.derive("HmacSHA3-256", salt, sharedSecret, "app v1 enc".getBytes("UTF-8"), 32);
 * </pre>
 * <p>
 * 알고리즘 이름은 {@link Hmac#getInstance(String, byte[])} 와 같다. {@code "HmacSHA256"}, {@code "HmacSHA3-256"} 등을 쓴다.
 * 출력은 해시 길이의 255 배까지 만들 수 있다. 용도가 다른 키는 {@code info} 를 다르게 하여 구분한다.
 * </p>
 */
public final class Hkdf {

    /**
     * 인스턴스를 만들 수 없다. 정적 메소드만 쓴다.
     */
    private Hkdf() {
    }

    /**
     * 추출 단계이다. {@code PRK = HMAC(salt, IKM)} 을 계산한다.
     *
     * @param algorithm HMAC 알고리즘 이름 (예 : {@code "HmacSHA256"})
     * @param salt 솔트. {@code null} 이거나 비어 있으면 해시 길이만큼의 0 바이트를 쓴다.
     * @param ikm 입력 키 재료
     * @return 의사난수 키(PRK). 길이는 해시 출력 길이와 같다.
     * @throws NoSuchAlgorithmException 지원하지 않는 알고리즘인 경우
     */
    public static byte[] extract(String algorithm, byte[] salt, byte[] ikm) throws NoSuchAlgorithmException {
        byte[] key = salt;
        if (key == null || key.length == 0) {
            Hmac probe = Hmac.getInstance(algorithm, new byte[0]);
            key = new byte[probe.getMacLength()];
            probe.destroy();
        }
        return Hmac.mac(algorithm, key, ikm);
    }

    /**
     * 확장 단계이다. PRK 에서 원하는 길이의 출력 키 재료를 만든다.
     *
     * @param algorithm HMAC 알고리즘 이름
     * @param prk 의사난수 키. 길이는 해시 출력 길이 이상이어야 한다.
     * @param info 용도 구분 정보. {@code null} 이면 빈 값으로 본다.
     * @param length 출력 길이(바이트). 1 이상, 해시 길이의 255 배 이하이다.
     * @return 출력 키 재료
     * @throws NoSuchAlgorithmException 지원하지 않는 알고리즘인 경우
     * @throws IllegalArgumentException PRK 가 너무 짧거나 출력 길이가 범위를 벗어난 경우
     */
    public static byte[] expand(String algorithm, byte[] prk, byte[] info, int length) throws NoSuchAlgorithmException {
        Hmac hmac = Hmac.getInstance(algorithm, prk);
        try {
            int hashLen = hmac.getMacLength();
            if (prk.length < hashLen) {
                throw new IllegalArgumentException("PRK 는 해시 길이(" + hashLen + "바이트) 이상이어야 한다.");
            }
            if (length < 1 || length > 255 * hashLen) {
                throw new IllegalArgumentException("출력 길이는 1 이상 " + (255 * hashLen) + " 이하여야 한다 : " + length);
            }
            byte[] okm = new byte[length];
            byte[] t = new byte[0];
            int done = 0;
            for (int counter = 1; done < length; counter++) {
                hmac.update(t);
                if (info != null) {
                    hmac.update(info);
                }
                hmac.update((byte) counter);
                byte[] next = hmac.doFinal();
                Zeroizer.wipe(t);
                t = next;
                int take = Math.min(hashLen, length - done);
                System.arraycopy(t, 0, okm, done, take);
                done += take;
            }
            Zeroizer.wipe(t);
            return okm;
        } finally {
            hmac.destroy();
        }
    }

    /**
     * 추출과 확장을 한 번에 한다.
     *
     * @param algorithm HMAC 알고리즘 이름
     * @param salt 솔트 ({@code null} 가능)
     * @param ikm 입력 키 재료
     * @param info 용도 구분 정보 ({@code null} 가능)
     * @param length 출력 길이(바이트)
     * @return 출력 키 재료
     * @throws NoSuchAlgorithmException 지원하지 않는 알고리즘인 경우
     * @throws IllegalArgumentException 출력 길이가 범위를 벗어난 경우
     */
    public static byte[] derive(String algorithm, byte[] salt, byte[] ikm, byte[] info, int length)
            throws NoSuchAlgorithmException {
        byte[] prk = extract(algorithm, salt, ikm);
        try {
            return expand(algorithm, prk, info, length);
        } finally {
            Zeroizer.wipe(prk);
        }
    }
}
