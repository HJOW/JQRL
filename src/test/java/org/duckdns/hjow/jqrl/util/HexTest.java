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
package org.duckdns.hjow.jqrl.util;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.fail;

import org.junit.Test;

/**
 * {@link Hex} 의 인코딩과 디코딩을 검증하는 테스트이다.
 */
public class HexTest {

    /**
     * JUnit 이 테스트 인스턴스를 만들 때 사용하는 기본 생성자이다. 직접 호출하지 않는다.
     */
    public HexTest() {
    }

    /**
     * 알려진 값이 소문자로 인코딩되는지 확인한다.
     */
    @Test
    public void encodesLowerCase() {
        assertEquals("", Hex.encode(new byte[0]));
        assertEquals("00ff7f80", Hex.encode(new byte[] {0, (byte) 0xFF, 0x7F, (byte) 0x80}));
        assertEquals("abcdef0123456789", Hex.encode(new byte[] {
            (byte) 0xAB, (byte) 0xCD, (byte) 0xEF, 0x01, 0x23, 0x45, 0x67, (byte) 0x89}));
        assertEquals("0203", Hex.encode(new byte[] {1, 2, 3, 4}, 1, 2));
    }

    /**
     * 0 ~ 255 의 모든 바이트가 인코딩과 디코딩을 거쳐 원래대로 돌아오고, 표준 포맷 결과와 같은지 확인한다.
     */
    @Test
    public void allByteValuesRoundTrip() {
        byte[] all = new byte[256];
        StringBuilder expected = new StringBuilder();
        for (int i = 0; i < 256; i++) {
            all[i] = (byte) i;
            expected.append(String.format("%02x", Integer.valueOf(i)));
        }
        String encoded = Hex.encode(all);
        assertEquals(expected.toString(), encoded);
        assertArrayEquals(all, Hex.decode(encoded));
        assertArrayEquals(all, Hex.decode(encoded.toUpperCase()));
    }

    /**
     * 대문자와 소문자가 섞여도 디코딩되는지 확인한다.
     */
    @Test
    public void decodesMixedCase() {
        assertArrayEquals(new byte[] {(byte) 0xAB, (byte) 0xCD, (byte) 0xEF}, Hex.decode("aBCdEf"));
        assertEquals(0, Hex.decode("").length);
    }

    /**
     * 홀수 길이를 거부하는지 확인한다.
     */
    @Test
    public void rejectsOddLength() {
        assertRejected("abc");
        assertRejected("0");
    }

    /**
     * 16진수 문자 22개 외의 모든 문자(0 ~ 65535)를 거부하는지 확인한다. 경계값 인접 문자를 포함한다.
     */
    @Test
    public void rejectsEveryNonHexCharacter() {
        String valid = "0123456789abcdefABCDEF";
        for (int c = 0; c < 65536; c++) {
            String text = "0" + (char) c;
            boolean isValid = valid.indexOf(c) >= 0;
            try {
                byte[] out = Hex.decode(text);
                if (!isValid) {
                    fail("거부해야 하는 문자를 받았다 : U+" + Integer.toHexString(c));
                }
                assertEquals(1, out.length);
            } catch (IllegalArgumentException e) {
                if (isValid) {
                    fail("받아야 하는 문자를 거부했다 : U+" + Integer.toHexString(c));
                }
            }
        }
    }

    /**
     * 범위가 잘못된 인코딩 요청을 거부하는지 확인한다.
     */
    @Test
    public void encodeChecksRange() {
        try {
            Hex.encode(new byte[2], 1, 2);
            fail("범위 오류가 나야 한다");
        } catch (IndexOutOfBoundsException expected) {
            // 정상
        }
    }

    /**
     * 디코딩이 거부되는지 확인하는 보조 메소드이다.
     *
     * @param text 디코딩할 문자열
     */
    private static void assertRejected(String text) {
        try {
            Hex.decode(text);
            fail("거부해야 한다 : " + text);
        } catch (IllegalArgumentException expected) {
            // 정상
        }
    }
}
