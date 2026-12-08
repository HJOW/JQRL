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
import static org.junit.Assume.assumeNoException;

import java.security.NoSuchAlgorithmException;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

import org.duckdns.hjow.jqrl.util.Hex;
import org.junit.Test;

/**
 * {@link Pbkdf2} 를 검증하는 테스트이다. RFC 6070 (SHA-1), RFC 7914 (SHA-256) 의 벡터와
 * 파이썬 {@code hashlib.pbkdf2_hmac} 으로 만든 값을 쓰고, JDK 의 {@code SecretKeyFactory} 와도 비교한다.
 */
public class Pbkdf2Test {

    /**
     * JUnit 이 테스트 인스턴스를 만들 때 사용하는 기본 생성자이다. 직접 호출하지 않는다.
     */
    public Pbkdf2Test() {
    }

    /**
     * ASCII 문자열을 바이트로 바꾼다.
     *
     * @param text ASCII 문자열
     * @return 바이트 배열
     */
    private static byte[] ascii(String text) {
        byte[] out = new byte[text.length()];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) text.charAt(i);
        }
        return out;
    }

    /**
     * 같은 입력으로 반복 횟수 1, 2, 4096 의 결과를 확인한다.
     *
     * @param algorithm HMAC 알고리즘
     * @param c1 반복 1회의 기대값
     * @param c2 반복 2회의 기대값
     * @param c4096 반복 4096회의 기대값
     * @throws Exception 예기치 못한 오류
     */
    private static void check(String algorithm, String c1, String c2, String c4096) throws Exception {
        byte[] password = ascii("password");
        byte[] salt = ascii("salt");
        assertEquals(algorithm + " c=1", c1, Hex.encode(Pbkdf2.derive(algorithm, password, salt, 1, 20)));
        assertEquals(algorithm + " c=2", c2, Hex.encode(Pbkdf2.derive(algorithm, password, salt, 2, 20)));
        assertEquals(algorithm + " c=4096", c4096, Hex.encode(Pbkdf2.derive(algorithm, password, salt, 4096, 20)));
    }

    /**
     * RFC 6070 의 HMAC-SHA1 벡터와 같은 입력의 다른 해시 결과를 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void knownAnswers() throws Exception {
        check("HmacSHA1", "0c60c80f961f0e71f3a9b524af6012062fe037a6", "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957",
                "4b007901b765489abead49d926f721d065a429c1");
        check("HmacSHA256", "120fb6cffcf8b32c43e7225256c4f837a86548c9", "ae4d0c95af6b46d32d0adff928f06dd02a303f8e",
                "c5e478d59288c841aa530db6845c4c8d962893a0");
        check("HmacSHA512", "867f70cf1ade02cff3752599a3a53dc4af34c7a6", "e1d9c16aa681708a45f5c7c4e215ceb66e011a2e",
                "d197b1b33db0143e018b12f3d1d1479e6cdebdcc");
        check("HmacSHA3-256", "94613f3ee2ea730e0b06754f3fc816d4f87c9be9", "4c915baedd1773383e77fcfe38114ca7514010ad",
                "778b6e237a0f49621549ff70d218d2080756b9fb");
        check("HmacSHA3-512", "f7a2684630ec0f81f23abbf606278deeaad1a350", "d6824ab17801706ad465f3196eb80dde20378696",
                "2bfaf2d5ceb6d10f5e262cd902488cfd4489614e");
    }

    /**
     * 출력이 해시 길이를 넘는 경우(여러 블록)와 RFC 7914 의 벡터를 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void multipleBlocks() throws Exception {
        assertEquals("348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1c635518c7dac47e9",
                Hex.encode(Pbkdf2.derive("HmacSHA256", ascii("passwordPASSWORDpassword"),
                        ascii("saltSALTsaltSALTsaltSALTsaltSALTsalt"), 4096, 40)));
        assertEquals("55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef31"
                + "7c71b845b1e30bd509112041d3a19783",
                Hex.encode(Pbkdf2.derive("HmacSHA256", ascii("passwd"), ascii("salt"), 1, 64)));
        assertEquals("08fc5c2d4556b24555c0203f1d8b488582f77e8456a093d0af831fb024c3fb8ee23cf2994ce1340722a163eb8d1d602e"
                + "284bd868cbbad6bbd38194703fca30402eed55c88b798e2e47f216c7236f7d97de388d549cb9980c326383604877e8c7"
                + "e8f95ff8", Hex.encode(Pbkdf2.derive("HmacSHA3-256", "päss".toCharArray(), ascii("S"), 3, 100)));
    }

    /**
     * 문자 배열 패스워드가 UTF-8 로 변환되어 쓰이는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void charPasswordUsesUtf8() throws Exception {
        byte[] viaChars = Pbkdf2.derive("HmacSHA256", "가나".toCharArray(), ascii("salt"), 10, 32);
        byte[] viaBytes = Pbkdf2.derive("HmacSHA256", new byte[] {(byte) 0xea, (byte) 0xb0, (byte) 0x80, (byte) 0xeb,
            (byte) 0x82, (byte) 0x98}, ascii("salt"), 10, 32);
        assertEquals(Hex.encode(viaBytes), Hex.encode(viaChars));
    }

    /**
     * JDK 의 {@code PBKDF2WithHmacSHA1} / {@code PBKDF2WithHmacSHA256} 과 같은 결과인지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void matchesJdk() throws Exception {
        String[][] pairs = {{"PBKDF2WithHmacSHA1", "HmacSHA1"}, {"PBKDF2WithHmacSHA256", "HmacSHA256"},
            {"PBKDF2WithHmacSHA512", "HmacSHA512"}};
        int compared = 0;
        for (int i = 0; i < pairs.length; i++) {
            SecretKeyFactory factory;
            try {
                factory = SecretKeyFactory.getInstance(pairs[i][0]);
            } catch (NoSuchAlgorithmException e) {
                continue;
            }
            char[] password = "correct horse battery staple".toCharArray();
            byte[] salt = ascii("0123456789abcdef");
            byte[] expected = factory.generateSecret(new PBEKeySpec(password, salt, 1000, 40 * 8)).getEncoded();
            assertEquals(pairs[i][0], Hex.encode(expected),
                    Hex.encode(Pbkdf2.derive(pairs[i][1], password, salt, 1000, 40)));
            compared++;
        }
        if (compared == 0) {
            assumeNoException(new NoSuchAlgorithmException("JDK 에 PBKDF2 가 없다."));
        }
    }

    /**
     * 잘못된 인자를 거부하는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void rejectsBadArguments() throws Exception {
        try {
            Pbkdf2.derive("HmacSHA256", ascii("p"), ascii("s"), 0, 16);
            fail("반복 횟수 0 은 거부해야 한다.");
        } catch (IllegalArgumentException expected) {
            assertTrue(true);
        }
        try {
            Pbkdf2.derive("HmacSHA256", ascii("p"), ascii("s"), 1, 0);
            fail("키 길이 0 은 거부해야 한다.");
        } catch (IllegalArgumentException expected) {
            assertTrue(true);
        }
        try {
            Pbkdf2.derive("HmacNOPE", ascii("p"), ascii("s"), 1, 16);
            fail("지원하지 않는 알고리즘은 거부해야 한다.");
        } catch (NoSuchAlgorithmException expected) {
            assertTrue(true);
        }
    }
}
