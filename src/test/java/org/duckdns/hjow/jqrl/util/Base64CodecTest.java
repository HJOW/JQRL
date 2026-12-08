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
import static org.junit.Assume.assumeTrue;

import java.lang.reflect.Method;
import java.util.Random;

import org.junit.Test;

/**
 * {@link Base64Codec} 의 인코딩과 디코딩을 검증하는 테스트이다.
 */
public class Base64CodecTest {

    /**
     * JUnit 이 테스트 인스턴스를 만들 때 사용하는 기본 생성자이다. 직접 호출하지 않는다.
     */
    public Base64CodecTest() {
    }

    /**
     * RFC 4648 의 시험 벡터를 인코딩과 디코딩으로 확인한다.
     *
     * @throws Exception 문자셋 처리 중 오류가 난 경우
     */
    @Test
    public void rfc4648Vectors() throws Exception {
        String[][] vectors = {
            {"", ""}, {"f", "Zg=="}, {"fo", "Zm8="}, {"foo", "Zm9v"},
            {"foob", "Zm9vYg=="}, {"fooba", "Zm9vYmE="}, {"foobar", "Zm9vYmFy"}
        };
        for (int i = 0; i < vectors.length; i++) {
            byte[] raw = vectors[i][0].getBytes("US-ASCII");
            assertEquals(vectors[i][1], Base64Codec.encode(raw));
            assertArrayEquals(raw, Base64Codec.decode(vectors[i][1]));
        }
    }

    /**
     * 표준과 URL 안전 알파벳의 차이(62, 63 번째 문자)를 확인한다.
     */
    @Test
    public void urlSafeAlphabet() {
        byte[] data = {(byte) 0xFB, (byte) 0xFF, (byte) 0xFE};
        assertEquals("+//+", Base64Codec.encode(data));
        assertEquals("-__-", Base64Codec.encodeUrlSafe(data));
        assertArrayEquals(data, Base64Codec.decode("+//+"));
        assertArrayEquals(data, Base64Codec.decode("-__-"));
        assertEquals("Zg", Base64Codec.encodeUrlSafe(new byte[] {'f'}));
    }

    /**
     * 패딩이 없는 입력과 공백, 줄바꿈이 섞인 입력을 받아들이는지 확인한다.
     */
    @Test
    public void decodeIsLenientAboutPaddingAndWhitespace() {
        assertArrayEquals(new byte[] {'f'}, Base64Codec.decode("Zg"));
        assertArrayEquals(new byte[] {'f', 'o'}, Base64Codec.decode("Zm8"));
        assertArrayEquals(new byte[] {'f', 'o', 'o', 'b', 'a', 'r'}, Base64Codec.decode(" Zm9v\r\n\tYm Fy\n"));
        assertArrayEquals(new byte[] {'f'}, Base64Codec.decode("Zg==\n"));
    }

    /**
     * 잘못된 Base64 문자열을 모두 거부하는지 확인한다.
     */
    @Test
    public void rejectsMalformedInput() {
        String[] bad = {
            "Z",            // 6비트만으로는 바이트가 되지 않음
            "Zm9vY",        // 데이터 문자 수가 4n+1
            "Zg=",          // 패딩 부족
            "Zg===",        // 패딩 과다
            "Zm9v=",        // 불필요한 패딩
            "Zg==Zg==",     // 패딩 뒤에 데이터
            "Zh==",         // 마지막 문자에 0 이 아닌 남는 비트
            "Zm9=",         // 마지막 문자에 0 이 아닌 남는 비트
            "Zm9!",         // 알파벳이 아닌 문자
            "Zm 9v!",
            "Zm9é",
            "="             // 데이터 없이 패딩만
        };
        for (int i = 0; i < bad.length; i++) {
            try {
                Base64Codec.decode(bad[i]);
                fail("거부해야 한다 : " + bad[i]);
            } catch (IllegalArgumentException expected) {
                // 정상
            }
        }
    }

    /**
     * 알파벳 64글자, 공백 4종, 패딩 문자 외의 모든 문자(0 ~ 65535)를 거부하는지 확인한다.
     * <p>"AAA" 뒤에 문자 하나를 붙여 디코딩한다. 알파벳은 4글자(3바이트)가 되고, 공백과 '=' 는 3글자(2바이트)가 된다.</p>
     */
    @Test
    public void onlyAlphabetCharactersDecode() {
        String accepted = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_ \t\r\n=";
        for (int c = 0; c < 65536; c++) {
            boolean expectedOk = accepted.indexOf(c) >= 0;
            boolean ok;
            try {
                Base64Codec.decode("AAA" + (char) c);
                ok = true;
            } catch (IllegalArgumentException e) {
                ok = false;
            }
            assertEquals("문자 U+" + Integer.toHexString(c), expectedOk, ok);
        }
    }

    /**
     * 길이 0 ~ 300 의 무작위 데이터로 일반, URL 안전, 줄바꿈 인코딩의 왕복을 확인한다.
     */
    @Test
    public void randomRoundTrip() {
        Random rnd = new Random(20261208L);
        for (int len = 0; len <= 300; len++) {
            byte[] data = new byte[len];
            rnd.nextBytes(data);
            assertArrayEquals(data, Base64Codec.decode(Base64Codec.encode(data)));
            assertArrayEquals(data, Base64Codec.decode(Base64Codec.encodeUrlSafe(data)));
            assertArrayEquals(data, Base64Codec.decode(Base64Codec.encode(data, 64, "\r\n")));
        }
    }

    /**
     * 줄바꿈 인코딩이 지정한 글자 수마다 줄을 나누고 마지막 줄 뒤에는 줄바꿈이 없는지 확인한다.
     */
    @Test
    public void lineWrapping() {
        byte[] data = new byte[100];
        String wrapped = Base64Codec.encode(data, 16, "\n");
        String[] lines = wrapped.split("\n", -1);
        assertEquals(9, lines.length);
        for (int i = 0; i < lines.length - 1; i++) {
            assertEquals(16, lines[i].length());
        }
        assertEquals(true, lines[lines.length - 1].length() > 0 && lines[lines.length - 1].length() <= 16);
        assertEquals(Base64Codec.encode(data), wrapped.replace("\n", ""));
        assertEquals(Base64Codec.encode(new byte[3], 64, "\n"), "AAAA");
    }

    /**
     * 줄바꿈 인코딩의 잘못된 인자를 거부하는지 확인한다.
     */
    @Test
    public void lineWrappingRejectsBadArguments() {
        int[] lengths = {0, -4, 5, 63};
        for (int i = 0; i < lengths.length; i++) {
            try {
                Base64Codec.encode(new byte[10], lengths[i], "\n");
                fail("거부해야 한다 : " + lengths[i]);
            } catch (IllegalArgumentException expected) {
                // 정상
            }
        }
        try {
            Base64Codec.encode(new byte[10], 64, null);
            fail("널 구분자는 거부해야 한다");
        } catch (NullPointerException expected) {
            // 정상
        }
    }

    /**
     * 자바 8 이상에서는 내장 {@code java.util.Base64} 와 결과가 같은지 비교한다. 자바 6 에서는 건너뛴다.
     *
     * @throws Exception 리플렉션 호출 중 오류가 난 경우
     */
    @Test
    public void matchesJdkBase64WhenAvailable() throws Exception {
        Class<?> base64 = null;
        try {
            base64 = Class.forName("java.util.Base64");
        } catch (ClassNotFoundException e) {
            base64 = null;
        }
        assumeTrue(base64 != null);
        Object encoder = base64.getMethod("getEncoder").invoke(null);
        Object urlEncoder = base64.getMethod("getUrlEncoder").invoke(null);
        Class<?> encoderClass = Class.forName("java.util.Base64$Encoder");
        Method encodeToString = encoderClass.getMethod("encodeToString", byte[].class);
        Random rnd = new Random(7L);
        for (int len = 0; len <= 100; len++) {
            byte[] data = new byte[len];
            rnd.nextBytes(data);
            assertEquals(encodeToString.invoke(encoder, (Object) data), Base64Codec.encode(data));
            String url = (String) encodeToString.invoke(urlEncoder, (Object) data);
            assertEquals(url.replace("=", ""), Base64Codec.encodeUrlSafe(data));
        }
    }
}
