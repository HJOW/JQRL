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

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.security.NoSuchAlgorithmException;

import org.duckdns.hjow.jqrl.util.Hex;
import org.junit.Test;

/**
 * {@link Hkdf} 를 검증하는 테스트이다. SHA-256 은 RFC 5869 부록 A 의 벡터이고,
 * 나머지는 파이썬 {@code hmac} 모듈로 만든 독립 구현의 결과이다.
 */
public class HkdfTest {

    /**
     * JUnit 이 테스트 인스턴스를 만들 때 사용하는 기본 생성자이다. 직접 호출하지 않는다.
     */
    public HkdfTest() {
    }

    /**
     * {@code first} 부터 시작해 1씩 커지는 바이트 배열을 만든다.
     *
     * @param first 첫 값
     * @param length 길이
     * @return 배열
     */
    private static byte[] range(int first, int length) {
        byte[] out = new byte[length];
        for (int i = 0; i < length; i++) {
            out[i] = (byte) (first + i);
        }
        return out;
    }

    /**
     * 같은 값이 반복되는 배열을 만든다.
     *
     * @param value 채울 값
     * @param length 길이
     * @return 배열
     */
    private static byte[] filled(int value, int length) {
        byte[] out = new byte[length];
        java.util.Arrays.fill(out, (byte) value);
        return out;
    }

    /**
     * RFC 5869 A.1 (SHA-256, 기본 사용) 벡터를 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void rfc5869TestCase1() throws Exception {
        byte[] ikm = filled(0x0b, 22);
        byte[] salt = range(0x00, 13);
        byte[] info = range(0xf0, 10);
        byte[] prk = Hkdf.extract("HmacSHA256", salt, ikm);
        assertEquals("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5", Hex.encode(prk));
        assertEquals("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
                Hex.encode(Hkdf.expand("HmacSHA256", prk, info, 42)));
        assertEquals("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
                Hex.encode(Hkdf.derive("HmacSHA256", salt, ikm, info, 42)));
    }

    /**
     * RFC 5869 A.3 (솔트와 info 가 비어 있는 경우) 벡터를 확인한다. 솔트가 {@code null} 일 때도 같다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void rfc5869TestCase3() throws Exception {
        byte[] ikm = filled(0x0b, 22);
        String prk = "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04";
        String okm = "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8";
        assertEquals(prk, Hex.encode(Hkdf.extract("HmacSHA256", new byte[0], ikm)));
        assertEquals(prk, Hex.encode(Hkdf.extract("HmacSHA256", null, ikm)));
        assertEquals(okm, Hex.encode(Hkdf.derive("HmacSHA256", new byte[0], ikm, new byte[0], 42)));
        assertEquals(okm, Hex.encode(Hkdf.derive("HmacSHA256", null, ikm, null, 42)));
    }

    /**
     * SHA-3 와 SHA-512 를 쓰는 HKDF 가 독립 구현의 결과와 같은지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void sha3AndSha512Vectors() throws Exception {
        byte[] ikm = range(0x00, 32);
        byte[] salt = range(0x40, 32);
        byte[] info = range(0xa0, 32);
        byte[] prk = Hkdf.extract("HmacSHA3-256", salt, ikm);
        assertEquals("81c532d0d0c859fc6aa85620057359ff184f8f39ffe686268db983eee1dc13d0", Hex.encode(prk));
        assertEquals("7a64821f01e0754ccd9085d5bf56d2a9eecdca98e181ed99bd8c909ced0c3e005575941b83264ccd5b8d4537115f916b"
                + "26ab040a8bdcc9a273f79cf4668da2425cad7d62a41239154e5c1b66ca97591b9f6010a6eb2b8c70847c71e79b912a00"
                + "8009c66f", Hex.encode(Hkdf.expand("HmacSHA3-256", prk, info, 100)));

        assertEquals("138d8521e5a346a9cb770f762b9c04d9ca317409fb6a3ef9cb905228385589ae883bbe8b07b009f0e08b5dfe5922f645"
                + "757f", Hex.encode(Hkdf.derive("HmacSHA3-384", range(0, 13), filled(0x0b, 22), range(0xf0, 10), 50)));

        assertEquals("38bd71e45b397b775b563365a33258a6fd83abc1e86acf042f0723c2b68ebf073a75c34c69328835ee4c2036241b2db5"
                + "55b45cde51d722a865dec3bfb298412ce993569eed65",
                Hex.encode(Hkdf.derive("HmacSHA3-512", new byte[0], filled(0x0b, 22), new byte[0], 70)));

        assertEquals("1e9ca095c7a40cfd227b2dae53c81bdce87ebac0bf4cc876e5a4b32e1c7d000e696931ad3de6e18bc14355caa5cdebc3"
                + "25f3f52f1bb99d250a80654e78c1fc826d8d242e1143552529e161314d6b221bb2f533f9f430c803603d254d132b31e6"
                + "e3c50d588a6fea90f05978d48aeff49732cc4e844b85a6540718df2aa1fcf1e2885b6fc7511454a360c5b75fe1cfb259"
                + "c86ae1a1202968eb41623b552c3a4cda7c31d324b65279c18e8a510751304d560b3505138a1f02e806ffb457d3f086e"
                + "8d64002e0882cdb99", Hex.encode(Hkdf.derive("HmacSHA512", salt, ikm, info, 200)));
    }

    /**
     * 출력 길이의 경계와 잘못된 인자를 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void lengthLimitsAndBadArguments() throws Exception {
        byte[] prk = filled(1, 32);
        assertEquals(1, Hkdf.expand("HmacSHA256", prk, null, 1).length);
        assertEquals(255 * 32, Hkdf.expand("HmacSHA256", prk, null, 255 * 32).length);
        int[] bad = {0, -1, 255 * 32 + 1};
        for (int i = 0; i < bad.length; i++) {
            try {
                Hkdf.expand("HmacSHA256", prk, null, bad[i]);
                fail("출력 길이 " + bad[i] + " 는 거부해야 한다.");
            } catch (IllegalArgumentException expected) {
                assertTrue(true);
            }
        }
        try {
            Hkdf.expand("HmacSHA256", filled(1, 31), null, 16);
            fail("해시보다 짧은 PRK 는 거부해야 한다.");
        } catch (IllegalArgumentException expected) {
            assertTrue(true);
        }
        try {
            Hkdf.derive("HmacNOPE", null, prk, null, 16);
            fail("지원하지 않는 알고리즘은 거부해야 한다.");
        } catch (NoSuchAlgorithmException expected) {
            assertTrue(true);
        }
    }

    /**
     * {@code info} 가 다르면 출력이 달라지고, 짧은 출력은 긴 출력의 앞부분과 같은지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void infoSeparatesKeys() throws Exception {
        byte[] ikm = range(1, 40);
        String a = Hex.encode(Hkdf.derive("HmacSHA3-256", null, ikm, new byte[] {1}, 64));
        String b = Hex.encode(Hkdf.derive("HmacSHA3-256", null, ikm, new byte[] {2}, 64));
        assertTrue(!a.equals(b));
        String shortOut = Hex.encode(Hkdf.derive("HmacSHA3-256", null, ikm, new byte[] {1}, 20));
        assertEquals(a.substring(0, 40), shortOut);
    }
}
