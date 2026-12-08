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
package org.duckdns.hjow.jqrl.asn1;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.util.Random;

import org.junit.Test;

/**
 * {@link Pem} 의 PEM 인코딩과 디코딩을 검증하는 테스트이다.
 */
public class PemTest {

    /**
     * JUnit 이 테스트 인스턴스를 만들 때 사용하는 기본 생성자이다. 직접 호출하지 않는다.
     */
    public PemTest() {
    }

    /**
     * 출력 형식(경계 줄, 64자 줄바꿈, 마지막 줄바꿈)이 RFC 7468 과 같은지 확인한다.
     */
    @Test
    public void encodeProducesRfc7468Layout() {
        byte[] der = new byte[100];
        String pem = Pem.encode(Pem.LABEL_PUBLIC_KEY, der);
        String[] lines = pem.split("\n", -1);
        assertEquals("-----BEGIN PUBLIC KEY-----", lines[0]);
        assertEquals(64, lines[1].length());
        assertEquals(64, lines[2].length());
        assertEquals(136 - 128, lines[3].length());
        assertEquals("-----END PUBLIC KEY-----", lines[4]);
        assertEquals("", lines[5]);
        assertEquals(6, lines.length);
        assertEquals("-----BEGIN PRIVATE KEY-----\nAAEC\n-----END PRIVATE KEY-----\n",
                Pem.encode(Pem.LABEL_PRIVATE_KEY, new byte[] {0, 1, 2}));
    }

    /**
     * 길이 0 ~ 200 의 무작위 데이터가 PEM 을 거쳐 원래대로 돌아오는지 확인한다.
     *
     * @throws Exception 디코딩에 실패한 경우
     */
    @Test
    public void roundTrip() throws Exception {
        Random rnd = new Random(42L);
        for (int len = 0; len <= 200; len++) {
            byte[] der = new byte[len];
            rnd.nextBytes(der);
            String pem = Pem.encode("TEST DATA 1", der);
            assertArrayEquals(der, Pem.decode(pem, "TEST DATA 1"));
            assertArrayEquals(der, Pem.decode(pem, null));
            assertEquals("TEST DATA 1", Pem.readLabel(pem));
        }
    }

    /**
     * 윈도우 줄바꿈과 앞뒤 공백 줄이 있어도 읽을 수 있는지 확인한다.
     *
     * @throws Exception 디코딩에 실패한 경우
     */
    @Test
    public void decodeAcceptsCrlfAndSurroundingWhitespace() throws Exception {
        String pem = "\r\n  -----BEGIN PUBLIC KEY-----\r\nAAEC\r\nAwQF\r\n-----END PUBLIC KEY-----\r\n\r\n";
        assertArrayEquals(new byte[] {0, 1, 2, 3, 4, 5}, Pem.decode(pem, Pem.LABEL_PUBLIC_KEY));
    }

    /**
     * 형식이 잘못된 PEM 을 모두 거부하는지 확인한다.
     */
    @Test
    public void decodeRejectsMalformedPem() {
        String[] bad = {
            "",
            "AAEC",                                                                  // 경계 줄 없음
            "-----BEGIN PUBLIC KEY-----\nAAEC\n",                                    // 끝 줄 없음
            "-----BEGIN PUBLIC KEY-----\nAAEC\n-----END PRIVATE KEY-----\n",         // 레이블 불일치
            "-----BEGIN PUBLIC KEY\nAAEC\n-----END PUBLIC KEY-----\n",               // 시작 줄이 닫히지 않음
            "-----BEGIN -----\nAAEC\n-----END -----\n",                              // 빈 레이블
            "-----BEGIN PUBLIC KEY-----\nAA!C\n-----END PUBLIC KEY-----\n",          // 잘못된 Base64
            "-----BEGIN PUBLIC KEY-----\nAAEC\n-----END PUBLIC KEY-----\nextra",     // 끝 줄 뒤에 내용
            "-----BEGIN PUBLIC KEY-----\nAAEC\n-----END PUBLIC KEY-----\n"
                    + "-----BEGIN PUBLIC KEY-----\nAAEC\n-----END PUBLIC KEY-----\n" // 객체가 둘
        };
        for (int i = 0; i < bad.length; i++) {
            try {
                Pem.decode(bad[i], null);
                fail("거부해야 한다 : " + i);
            } catch (Asn1Exception expected) {
                // 정상
            }
        }
    }

    /**
     * 기대한 레이블과 다르면 거부하는지 확인한다.
     *
     * @throws Exception 레이블 읽기에 실패한 경우
     */
    @Test
    public void decodeChecksExpectedLabel() throws Exception {
        String pem = Pem.encode(Pem.LABEL_PUBLIC_KEY, new byte[] {1});
        try {
            Pem.decode(pem, Pem.LABEL_PRIVATE_KEY);
            fail("레이블이 다르면 거부해야 한다");
        } catch (Asn1Exception expected) {
            assertTrue(expected.getMessage().indexOf("PRIVATE KEY") >= 0);
        }
    }

    /**
     * 허용하지 않는 레이블로는 PEM 을 만들 수 없는지 확인한다.
     */
    @Test
    public void encodeRejectsBadLabels() {
        String[] bad = {"", "public key", "PUBLIC-KEY", "KEY\n", "KEY-----"};
        for (int i = 0; i < bad.length; i++) {
            try {
                Pem.encode(bad[i], new byte[1]);
                fail("거부해야 한다 : [" + bad[i] + "]");
            } catch (IllegalArgumentException expected) {
                // 정상
            }
        }
    }
}
