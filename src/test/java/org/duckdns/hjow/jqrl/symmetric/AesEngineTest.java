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

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.security.SecureRandom;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

import org.duckdns.hjow.jqrl.util.Hex;
import org.junit.Test;

/**
 * {@link AesEngine} 을 검증하는 테스트이다. FIPS 197 의 예제 벡터와, S-box 전체를 독립 계산한 값과 비교하고,
 * JDK 의 {@code AES/ECB/NoPadding} 과도 비교한다.
 */
public class AesEngineTest {

    /**
     * JUnit 이 테스트 인스턴스를 만들 때 사용하는 기본 생성자이다. 직접 호출하지 않는다.
     */
    public AesEngineTest() {
    }

    /**
     * 0, 1, 2, ... 로 이어지는 바이트 배열을 만든다.
     *
     * @param length 길이
     * @return 배열
     */
    private static byte[] counting(int length) {
        byte[] out = new byte[length];
        for (int i = 0; i < length; i++) {
            out[i] = (byte) i;
        }
        return out;
    }

    /**
     * 블록 하나를 암호화해서 16진수로 돌려준다.
     *
     * @param key 키
     * @param plain 16바이트 평문
     * @return 암호문 16진수
     */
    private static String encrypt(byte[] key, byte[] plain) {
        AesEngine aes = new AesEngine(key);
        byte[] out = new byte[16];
        aes.encryptBlock(plain, 0, out, 0);
        aes.destroy();
        return Hex.encode(out);
    }

    /**
     * FIPS 197 부록 C 의 AES-128, AES-192, AES-256 예제를 확인한다.
     */
    @Test
    public void fips197Examples() {
        byte[] plain = Hex.decode("00112233445566778899aabbccddeeff");
        assertEquals("69c4e0d86a7b0430d8cdb78070b4c55a", encrypt(counting(16), plain));
        assertEquals("dda97ca4864cdfe06eaf70a0ec0d7191", encrypt(counting(24), plain));
        assertEquals("8ea2b7ca516745bfeafc49904b496089", encrypt(counting(32), plain));
    }

    /**
     * FIPS 197 부록 B 의 예제를 확인한다.
     */
    @Test
    public void fips197AppendixB() {
        assertEquals("3925841d02dc09fbdc118597196a0b32",
                encrypt(Hex.decode("2b7e151628aed2a6abf7158809cf4f3c"), Hex.decode("3243f6a8885a308d313198a2e0370734")));
    }

    /**
     * 곱셈의 역원을 무차별 대입으로 찾아 S-box 값을 독립적으로 계산한다.
     *
     * @param b 입력 바이트 (0~255)
     * @return S-box 값 (0~255)
     */
    private static int referenceSbox(int b) {
        int inverse = 0;
        if (b != 0) {
            for (int y = 1; y < 256; y++) {
                if (referenceMul(b, y) == 1) {
                    inverse = y;
                    break;
                }
            }
        }
        int result = 0x63;
        for (int i = 0; i < 5; i++) {
            result ^= ((inverse << i) | (inverse >>> (8 - i))) & 0xff;
        }
        return result;
    }

    /**
     * GF(2^8) 에서 두 바이트를 곱한다. (느리지만 단순한 방식)
     *
     * @param a 첫째 값
     * @param b 둘째 값
     * @return 곱
     */
    private static int referenceMul(int a, int b) {
        int result = 0;
        int x = a;
        int y = b;
        while (y != 0) {
            if ((y & 1) != 0) {
                result ^= x;
            }
            x <<= 1;
            if ((x & 0x100) != 0) {
                x ^= 0x11b;
            }
            y >>>= 1;
        }
        return result;
    }

    /**
     * 256가지 모든 입력에서 상수 시간 S-box 가 독립 계산 값과 같은지 확인한다.
     */
    @Test
    public void sboxMatchesReferenceForAllInputs() {
        assertEquals(0x63, referenceSbox(0x00));
        assertEquals(0x7c, referenceSbox(0x01));
        assertEquals(0xed, referenceSbox(0x53));
        assertEquals(0x16, referenceSbox(0xff));
        for (int base = 0; base < 256; base += 8) {
            long packed = 0;
            for (int i = 7; i >= 0; i--) {
                packed = (packed << 8) | (base + i);
            }
            long result = AesEngine.sbox(packed);
            for (int i = 0; i < 8; i++) {
                assertEquals("S-box(" + (base + i) + ")", referenceSbox(base + i), (int) ((result >>> (8 * i)) & 0xff));
            }
        }
    }

    /**
     * 무작위 키와 블록에서 JDK 의 AES 와 결과가 같은지 확인한다. 키 길이 128/192/256 모두 확인한다.
     * (JDK 6 의 기본 정책은 128비트만 허용하므로 그 이상은 허용되는 경우에만 비교한다.)
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void matchesJdkAes() throws Exception {
        SecureRandom random = new SecureRandom();
        int[] sizes = {16, 24, 32};
        for (int s = 0; s < sizes.length; s++) {
            for (int n = 0; n < 25; n++) {
                byte[] key = new byte[sizes[s]];
                byte[] block = new byte[16];
                random.nextBytes(key);
                random.nextBytes(block);
                byte[] expected;
                try {
                    Cipher jdk = Cipher.getInstance("AES/ECB/NoPadding");
                    jdk.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"));
                    expected = jdk.doFinal(block);
                } catch (java.security.GeneralSecurityException e) {
                    // 제한 정책 JDK 에서는 128비트 초과 키를 쓸 수 없다.
                    assertTrue(sizes[s] > 16);
                    continue;
                }
                AesEngine aes = new AesEngine(key);
                byte[] out = new byte[16];
                aes.encryptBlock(block, 0, out, 0);
                assertArrayEquals("키 " + sizes[s] + "바이트", expected, out);
            }
        }
    }

    /**
     * 입력과 출력이 같은 배열이어도 되고, 배열 중간 위치도 처리하는지 확인한다.
     */
    @Test
    public void inPlaceAndOffsets() {
        byte[] key = counting(32);
        byte[] data = new byte[40];
        System.arraycopy(Hex.decode("00112233445566778899aabbccddeeff"), 0, data, 7, 16);
        AesEngine aes = new AesEngine(key);
        aes.encryptBlock(data, 7, data, 7);
        assertEquals("8ea2b7ca516745bfeafc49904b496089", Hex.encode(data, 7, 16));
        assertEquals(32, aes.getKeyLength());
    }

    /**
     * 잘못된 키 길이, 범위, 소거 후 사용을 거부하는지 확인한다.
     */
    @Test
    public void rejectsBadArguments() {
        int[] bad = {0, 15, 17, 31, 33, 64};
        for (int i = 0; i < bad.length; i++) {
            try {
                new AesEngine(new byte[bad[i]]);
                fail("키 길이 " + bad[i] + " 는 거부해야 한다.");
            } catch (IllegalArgumentException expected) {
                assertTrue(true);
            }
        }
        try {
            new AesEngine(null);
            fail("null 키는 거부해야 한다.");
        } catch (IllegalArgumentException expected) {
            assertTrue(true);
        }
        AesEngine aes = new AesEngine(new byte[16]);
        try {
            aes.encryptBlock(new byte[15], 0, new byte[16], 0);
            fail("짧은 입력은 거부해야 한다.");
        } catch (IllegalArgumentException expected) {
            assertTrue(true);
        }
        aes.destroy();
        aes.destroy();
        try {
            aes.encryptBlock(new byte[16], 0, new byte[16], 0);
            fail("소거된 엔진은 쓸 수 없어야 한다.");
        } catch (IllegalStateException expected) {
            assertTrue(true);
        }
    }
}
