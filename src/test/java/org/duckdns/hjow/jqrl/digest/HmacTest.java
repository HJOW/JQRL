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

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.junit.Assume.assumeTrue;

import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.duckdns.hjow.jqrl.util.Hex;
import org.junit.Test;

/**
 * {@link Hmac} 을 검증하는 테스트이다. 기대값은 파이썬 {@code hmac} 모듈이 계산한 값이며,
 * JDK 의 {@code javax.crypto.Mac} 과도 비교한다.
 */
public class HmacTest {

    /**
     * JUnit 이 테스트 인스턴스를 만들 때 사용하는 기본 생성자이다. 직접 호출하지 않는다.
     */
    public HmacTest() {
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
     * 키가 20바이트인 {@code "Hi There"} 벡터를 확인한다. (SHA3-224/256/384/512)
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void hiThereVectors() throws Exception {
        byte[] key = filled(0x0b, 20);
        byte[] data = ascii("Hi There");
        assertEquals("3b16546bbc7be2706a031dcafd56373d9884367641d8c59af3c860f7",
                Hex.encode(Hmac.mac("HmacSHA3-224", key, data)));
        assertEquals("ba85192310dffa96e2a3a40e69774351140bb7185e1202cdcc917589f95e16bb",
                Hex.encode(Hmac.mac("HmacSHA3-256", key, data)));
        assertEquals("68d2dcf7fd4ddd0a2240c8a437305f61fb7334cfb5d0226e1bc27dc10a2e723a20d370b47743130e26ac7e3d532886bd",
                Hex.encode(Hmac.mac("HmacSHA3-384", key, data)));
        assertEquals("eb3fbd4b2eaab8f5c504bd3a41465aacec15770a7cabac531e482f860b5ec7ba47ccb2c6f2afce8f88d22b6dc61380f2"
                + "3a668fd3888bb80537c0a0b86407689e", Hex.encode(Hmac.mac("HmacSHA3-512", key, data)));
    }

    /**
     * 키가 블록보다 길어서 해시로 줄여 쓰는 경우의 벡터를 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void longKeyVectors() throws Exception {
        byte[] key = filled(0xaa, 200);
        byte[] data = ascii("Test Using Larger Than Block-Size Key - Hash Key First");
        assertEquals("49ad92b02124fdac9627ae45e008a696182ab6bfb8470457777c744aeb9df06f",
                Hex.encode(Hmac.mac("HmacSHA3-256", key, data)));
        assertEquals("fafc7b7fe3332ce153966b27f6586fa5b49ec5d8dff3d7fd26a011451ca4c9de437913879159d9c5181a9a6f377ef18b"
                + "48399756decea695b04fe90a9d3b93d1", Hex.encode(Hmac.mac("HmacSHA3-512", key, data)));
    }

    /**
     * 키 길이가 블록 크기와 같은 경우의 벡터를 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void blockSizedKeyVector() throws Exception {
        byte[] key = new byte[32];
        for (int i = 0; i < key.length; i++) {
            key[i] = (byte) i;
        }
        assertEquals("b83bfd563059c9f54e75cb509af83aa3db5b6eda4ce07afe03063998dac54f3b",
                Hex.encode(Hmac.mac("HmacSHA3-256", key, ascii("Sample message for keylen=blocklen"))));
    }

    /**
     * RFC 4231 의 {@code "Hi There"} 벡터로 SHA-2 계열 HMAC 을 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void sha2Vectors() throws Exception {
        byte[] key = filled(0x0b, 20);
        byte[] data = ascii("Hi There");
        assertEquals("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
                Hex.encode(Hmac.mac("HmacSHA256", key, data)));
        assertEquals("afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6",
                Hex.encode(Hmac.mac("SHA-384", key, data)));
        assertEquals("87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4"
                + "be9d914eeb61f1702e696c203a126854", Hex.encode(Hmac.mac("hmacsha512", key, data)));
    }

    /**
     * 나눠서 입력해도 한 번에 입력한 것과 같고, {@code doFinal()} 뒤에 같은 키로 다시 쓸 수 있는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void incrementalAndReuse() throws Exception {
        byte[] key = ascii("secret key");
        byte[] data = new byte[500];
        for (int i = 0; i < data.length; i++) {
            data[i] = (byte) (i * 3);
        }
        byte[] expected = Hmac.mac("HmacSHA3-256", key, data);
        Hmac hmac = Hmac.getInstance("HmacSHA3-256", key);
        assertEquals(32, hmac.getMacLength());
        hmac.update(data, 0, 100);
        hmac.update(data[100]);
        hmac.update(java.util.Arrays.copyOfRange(data, 101, data.length));
        assertArrayEquals(expected, hmac.doFinal());
        assertArrayEquals(expected, hmac.doFinal(data));
        hmac.update(ascii("버려질 입력"));
        hmac.reset();
        assertArrayEquals(expected, hmac.doFinal(data));
    }

    /**
     * JDK 의 {@code Mac} 과 무작위 키와 데이터에서 결과가 같은지 확인한다. 키 길이는 블록 크기 앞뒤를 포함한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void matchesJdkMac() throws Exception {
        SecureRandom random = new SecureRandom();
        String[] algorithms = {"HmacSHA256", "HmacSHA384", "HmacSHA512", "HmacSHA1"};
        for (int a = 0; a < algorithms.length; a++) {
            for (int n = 0; n < 40; n++) {
                byte[] key = new byte[1 + random.nextInt(300)];
                byte[] data = new byte[random.nextInt(400)];
                random.nextBytes(key);
                random.nextBytes(data);
                Mac jdk = Mac.getInstance(algorithms[a]);
                jdk.init(new SecretKeySpec(key, algorithms[a]));
                assertArrayEquals(algorithms[a] + " 키 " + key.length, jdk.doFinal(data),
                        Hmac.mac(algorithms[a], key, data));
            }
        }
    }

    /**
     * JDK 16 이상에 내장된 HMAC-SHA3 와 결과가 같은지 확인한다. 내장되지 않은 JDK 에서는 건너뛴다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void matchesJdkSha3Mac() throws Exception {
        Mac probe;
        try {
            probe = Mac.getInstance("HmacSHA3-256");
        } catch (NoSuchAlgorithmException e) {
            probe = null;
        }
        assumeTrue("JDK 에 HmacSHA3 가 없어 비교를 건너뛴다.", probe != null);
        SecureRandom random = new SecureRandom();
        String[] algorithms = {"HmacSHA3-224", "HmacSHA3-256", "HmacSHA3-384", "HmacSHA3-512"};
        for (int a = 0; a < algorithms.length; a++) {
            for (int n = 0; n < 40; n++) {
                byte[] key = new byte[1 + random.nextInt(300)];
                byte[] data = new byte[random.nextInt(400)];
                random.nextBytes(key);
                random.nextBytes(data);
                Mac jdk = Mac.getInstance(algorithms[a]);
                jdk.init(new SecretKeySpec(key, algorithms[a]));
                assertArrayEquals(algorithms[a] + " 키 " + key.length, jdk.doFinal(data),
                        Hmac.mac(algorithms[a], key, data));
            }
        }
    }

    /**
     * 빈 키와 빈 데이터도 처리하고, 잘못된 인자는 거부하는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void edgeCases() throws Exception {
        assertEquals(32, Hmac.mac("HmacSHA256", new byte[0], new byte[0]).length);
        try {
            Hmac.getInstance("HmacMD99", new byte[1]);
            fail("지원하지 않는 이름은 거부해야 한다.");
        } catch (NoSuchAlgorithmException expected) {
            assertTrue(true);
        }
        try {
            Hmac.getInstance(null, new byte[1]);
            fail("null 이름은 거부해야 한다.");
        } catch (NoSuchAlgorithmException expected) {
            assertTrue(true);
        }
        try {
            Hmac.getInstance("HmacSHA256", null);
            fail("null 키는 거부해야 한다.");
        } catch (IllegalArgumentException expected) {
            assertTrue(true);
        }
    }

    /**
     * {@code destroy()} 뒤에는 객체를 쓸 수 없고, 여러 번 불러도 안전한지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void destroyDisablesObject() throws Exception {
        Hmac hmac = Hmac.getInstance("HmacSHA3-256", ascii("key"));
        assertFalse(hmac.isDestroyed());
        hmac.destroy();
        hmac.destroy();
        assertTrue(hmac.isDestroyed());
        try {
            hmac.update((byte) 1);
            fail("소거된 객체는 쓸 수 없어야 한다.");
        } catch (IllegalStateException expected) {
            assertTrue(true);
        }
        try {
            hmac.doFinal();
            fail("소거된 객체는 쓸 수 없어야 한다.");
        } catch (IllegalStateException expected) {
            assertTrue(true);
        }
    }
}
