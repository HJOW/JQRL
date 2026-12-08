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
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.security.MessageDigest;

import org.duckdns.hjow.jqrl.util.Hex;
import org.junit.Test;

/**
 * 임의 길이 출력 API({@link Shake}) 와 스펀지({@link KeccakSponge}), 순열({@link KeccakF1600})을 검증하는 테스트이다.
 */
public class ShakeTest {

    /**
     * JUnit 이 테스트 인스턴스를 만들 때 사용하는 기본 생성자이다. 직접 호출하지 않는다.
     */
    public ShakeTest() {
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
     * 바이트 배열의 SHA-256 해시를 16진수로 돌려준다. 긴 출력을 짧게 비교하려고 쓴다.
     *
     * @param data 입력
     * @return 16진수 문자열
     * @throws Exception 해시를 얻지 못한 경우
     */
    private static String sha256(byte[] data) throws Exception {
        return Hex.encode(MessageDigest.getInstance("SHA-256").digest(data));
    }

    /**
     * 빈 메시지와 {@code "abc"} 의 알려진 출력과 같은지 확인한다.
     */
    @Test
    public void knownAnswers() {
        assertEquals("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
                Hex.encode(Shake.shake128().squeeze(32)));
        assertEquals("5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8",
                Hex.encode(Shake.shake128(ascii("abc"), 32)));
        assertEquals("46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
                + "d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be",
                Hex.encode(Shake.shake256().squeeze(64)));
        assertEquals("483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
                + "d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4",
                Hex.encode(Shake.shake256(ascii("abc"), 64)));
    }

    /**
     * 율(168, 136바이트)을 여러 번 넘는 400바이트 출력이 알려진 값과 같은지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void longOutput() throws Exception {
        assertEquals("9c59ea198965edd8a0d9ce78ce330b466e3216746e2f75abf0a854aeae39d72b",
                sha256(Shake.shake128(ascii("abc"), 400)));
        assertEquals("0358898afa5dcf2648d0f9da1e7e812c60ffb5a8cc45939f0a9e1b721d3b30c6",
                sha256(Shake.shake256(ascii("abc"), 400)));
    }

    /**
     * 출력을 여러 번에 나눠 꺼내도 한 번에 꺼낸 것과 같은지 확인한다. 나누는 위치를 바꿔 가며 확인한다.
     */
    @Test
    public void incrementalSqueezeMatchesOneShot() {
        byte[] seed = ascii("incremental squeeze");
        byte[] expected = Shake.shake128(seed, 500);
        for (int step = 1; step <= 200; step += 13) {
            Shake xof = Shake.shake128().update(seed);
            byte[] out = new byte[500];
            int pos = 0;
            while (pos < out.length) {
                int n = Math.min(step, out.length - pos);
                xof.squeeze(out, pos, n);
                pos += n;
            }
            assertArrayEquals("조각 " + step, expected, out);
        }
    }

    /**
     * 입력을 쪼개 넣어도 한 번에 넣은 것과 같은지 확인한다.
     */
    @Test
    public void chunkedUpdateMatchesOneShot() {
        byte[] data = new byte[777];
        for (int i = 0; i < data.length; i++) {
            data[i] = (byte) (i * 31 + 5);
        }
        byte[] expected = Shake.shake256(data, 90);
        Shake xof = Shake.shake256();
        xof.update(data[0]);
        xof.update(data, 1, 200);
        xof.update(java.util.Arrays.copyOfRange(data, 201, data.length));
        assertArrayEquals(expected, xof.squeeze(90));
    }

    /**
     * 길이 0 출력을 허용하고, 음수 길이는 거부하는지 확인한다.
     */
    @Test
    public void zeroAndNegativeLength() {
        assertEquals(0, Shake.shake128().squeeze(0).length);
        try {
            Shake.shake128().squeeze(-1);
            fail("음수 길이는 거부해야 한다.");
        } catch (IllegalArgumentException expected) {
            assertTrue(true);
        }
    }

    /**
     * 짜내기를 시작한 뒤에는 입력할 수 없고, {@code reset()} 하면 다시 쓸 수 있는지 확인한다.
     */
    @Test
    public void updateAfterSqueezeIsRejected() {
        Shake xof = Shake.shake128();
        xof.update(ascii("abc"));
        xof.squeeze(1);
        try {
            xof.update((byte) 1);
            fail("짜내기 뒤 입력은 거부해야 한다.");
        } catch (IllegalStateException expected) {
            assertTrue(true);
        }
        xof.reset();
        xof.update(ascii("abc"));
        assertEquals("5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8", Hex.encode(xof.squeeze(32)));
    }

    /**
     * {@code copy()} 한 객체가 원본과 독립적인지, 같은 지점에서 같은 출력을 내는지 확인한다.
     */
    @Test
    public void copyIsIndependent() {
        Shake xof = Shake.shake256().update(ascii("abc"));
        Shake copy = xof.copy();
        xof.update(ascii("def"));
        assertEquals("483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
                + "d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4", Hex.encode(copy.squeeze(64)));
        assertArrayEquals(Shake.shake256(ascii("abcdef"), 16), xof.squeeze(16));
    }

    /**
     * 스펀지 생성 인자의 검증을 확인한다.
     */
    @Test
    public void spongeRejectsBadParameters() {
        int[] rates = {0, 7, 12, 200, 208, -8};
        for (int i = 0; i < rates.length; i++) {
            try {
                new KeccakSponge(rates[i], 0x06);
                fail("율 " + rates[i] + " 은 거부해야 한다.");
            } catch (IllegalArgumentException expected) {
                assertTrue(true);
            }
        }
        try {
            new KeccakSponge(136, 0);
            fail("접미사 0 은 거부해야 한다.");
        } catch (IllegalArgumentException expected) {
            assertTrue(true);
        }
    }

    /**
     * 순열이 잘못된 길이의 상태를 거부하고, 0 상태에서 알려진 첫 레인 값을 내는지 확인한다.
     */
    @Test
    public void permutation() {
        try {
            KeccakF1600.permute(new long[24]);
            fail("길이가 25 가 아닌 상태는 거부해야 한다.");
        } catch (IllegalArgumentException expected) {
            assertTrue(true);
        }
        long[] state = new long[KeccakF1600.STATE_LANES];
        KeccakF1600.permute(state);
        assertEquals(0xF1258F7940E1DDE7L, state[0]);
        assertEquals(0x84D5CCF933C0478AL, state[1]);
    }
}
