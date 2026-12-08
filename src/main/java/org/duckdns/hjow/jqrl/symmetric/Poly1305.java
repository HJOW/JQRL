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

import org.duckdns.hjow.jqrl.util.Bytes;
import org.duckdns.hjow.jqrl.util.Zeroizer;

/**
 * Poly1305 일회용 메시지 인증 코드이다. (RFC 8439 의 2.5절) 32바이트 키 하나로 메시지 하나만 인증해야 한다.
 * <p>
 * 130비트 수를 26비트 조각 5개로 나누어 64비트 정수 연산으로 계산한다. 분기와 표 조회가 없으므로 상수 시간이다.
 * 직접 쓰지 말고 {@link ChaCha20Poly1305} 를 쓴다.
 * </p>
 */
final class Poly1305 {

    /**
     * 26비트 조각의 마스크이다.
     */
    private static final long MASK26 = 0x3ffffffL;

    /**
     * 조정(clamp)한 키 r 의 조각들이다.
     */
    private long r0;

    /**
     * 조정한 키 r 의 둘째 조각이다.
     */
    private long r1;

    /**
     * 조정한 키 r 의 셋째 조각이다.
     */
    private long r2;

    /**
     * 조정한 키 r 의 넷째 조각이다.
     */
    private long r3;

    /**
     * 조정한 키 r 의 다섯째 조각이다.
     */
    private long r4;

    /**
     * 최종 결과에 더하는 값 s (키의 뒤쪽 16바이트)이다.
     */
    private final byte[] pad;

    /**
     * 누적값 h 의 첫째 조각이다.
     */
    private long h0;

    /**
     * 누적값 h 의 둘째 조각이다.
     */
    private long h1;

    /**
     * 누적값 h 의 셋째 조각이다.
     */
    private long h2;

    /**
     * 누적값 h 의 넷째 조각이다.
     */
    private long h3;

    /**
     * 누적값 h 의 다섯째 조각이다.
     */
    private long h4;

    /**
     * 아직 처리하지 못한 입력 조각이다.
     */
    private final byte[] buffer = new byte[16];

    /**
     * {@link #buffer} 에 들어 있는 바이트 수이다.
     */
    private int buffered;

    /**
     * 32바이트 키로 Poly1305 를 만든다.
     *
     * @param key 32바이트 일회용 키 (앞 16바이트가 r, 뒤 16바이트가 s)
     * @throws IllegalArgumentException 키 길이가 32 가 아닌 경우
     */
    Poly1305(byte[] key) {
        if (key == null || key.length != 32) {
            throw new IllegalArgumentException("Poly1305 키는 32바이트여야 한다.");
        }
        long t0 = Bytes.littleEndianToInt(key, 0) & 0xffffffffL;
        long t1 = Bytes.littleEndianToInt(key, 4) & 0xffffffffL;
        long t2 = Bytes.littleEndianToInt(key, 8) & 0xffffffffL;
        long t3 = Bytes.littleEndianToInt(key, 12) & 0xffffffffL;
        r0 = t0 & 0x3ffffffL;
        r1 = ((t0 >>> 26) | (t1 << 6)) & 0x3ffff03L;
        r2 = ((t1 >>> 20) | (t2 << 12)) & 0x3ffc0ffL;
        r3 = ((t2 >>> 14) | (t3 << 18)) & 0x3f03fffL;
        r4 = (t3 >>> 8) & 0x00fffffL;
        pad = new byte[16];
        System.arraycopy(key, 16, pad, 0, 16);
    }

    /**
     * 메시지 조각을 입력한다.
     *
     * @param data 데이터 배열
     * @param offset 시작 위치
     * @param length 길이
     */
    void update(byte[] data, int offset, int length) {
        int pos = offset;
        int remaining = length;
        if (buffered > 0) {
            int take = Math.min(16 - buffered, remaining);
            System.arraycopy(data, pos, buffer, buffered, take);
            buffered += take;
            pos += take;
            remaining -= take;
            if (buffered < 16) {
                return;
            }
            block(buffer, 0, 1L << 24);
            buffered = 0;
        }
        while (remaining >= 16) {
            block(data, pos, 1L << 24);
            pos += 16;
            remaining -= 16;
        }
        if (remaining > 0) {
            System.arraycopy(data, pos, buffer, 0, remaining);
            buffered = remaining;
        }
    }

    /**
     * 입력을 마치고 16바이트 태그를 돌려준다. 이 객체는 이후에 다시 쓰면 안 된다.
     *
     * @return 16바이트 태그
     */
    byte[] finish() {
        if (buffered > 0) {
            buffer[buffered] = 1;
            for (int i = buffered + 1; i < 16; i++) {
                buffer[i] = 0;
            }
            block(buffer, 0, 0L);
            buffered = 0;
        }
        // 완전한 캐리 전파
        long c = h1 >>> 26;
        h1 &= MASK26;
        h2 += c;
        c = h2 >>> 26;
        h2 &= MASK26;
        h3 += c;
        c = h3 >>> 26;
        h3 &= MASK26;
        h4 += c;
        c = h4 >>> 26;
        h4 &= MASK26;
        h0 += c * 5;
        c = h0 >>> 26;
        h0 &= MASK26;
        h1 += c;

        // h + 5 - 2^130 을 계산해서, 그 값이 음수가 아니면(h >= 2^130 - 5) 그 값을 쓴다.
        long g0 = h0 + 5;
        c = g0 >>> 26;
        g0 &= MASK26;
        long g1 = h1 + c;
        c = g1 >>> 26;
        g1 &= MASK26;
        long g2 = h2 + c;
        c = g2 >>> 26;
        g2 &= MASK26;
        long g3 = h3 + c;
        c = g3 >>> 26;
        g3 &= MASK26;
        long g4 = h4 + c - (1L << 26);
        long selectG = ~(g4 >> 63);
        long selectH = ~selectG;
        g4 &= MASK26;
        long f0 = (h0 & selectH) | (g0 & selectG);
        long f1 = (h1 & selectH) | (g1 & selectG);
        long f2 = (h2 & selectH) | (g2 & selectG);
        long f3 = (h3 & selectH) | (g3 & selectG);
        long f4 = (h4 & selectH) | (g4 & selectG);

        // 2^128 로 줄이고 s 를 더한다.
        long w0 = (f0 | (f1 << 26)) & 0xffffffffL;
        long w1 = ((f1 >>> 6) | (f2 << 20)) & 0xffffffffL;
        long w2 = ((f2 >>> 12) | (f3 << 14)) & 0xffffffffL;
        long w3 = ((f3 >>> 18) | (f4 << 8)) & 0xffffffffL;
        long acc = w0 + (Bytes.littleEndianToInt(pad, 0) & 0xffffffffL);
        byte[] tag = new byte[16];
        Bytes.intToLittleEndian((int) acc, tag, 0);
        acc = w1 + (Bytes.littleEndianToInt(pad, 4) & 0xffffffffL) + (acc >>> 32);
        Bytes.intToLittleEndian((int) acc, tag, 4);
        acc = w2 + (Bytes.littleEndianToInt(pad, 8) & 0xffffffffL) + (acc >>> 32);
        Bytes.intToLittleEndian((int) acc, tag, 8);
        acc = w3 + (Bytes.littleEndianToInt(pad, 12) & 0xffffffffL) + (acc >>> 32);
        Bytes.intToLittleEndian((int) acc, tag, 12);
        Zeroizer.wipe(pad);
        Zeroizer.wipe(buffer);
        h0 = 0;
        h1 = 0;
        h2 = 0;
        h3 = 0;
        h4 = 0;
        r0 = 0;
        r1 = 0;
        r2 = 0;
        r3 = 0;
        r4 = 0;
        return tag;
    }

    /**
     * 16바이트 블록 하나를 누적값에 반영한다. {@code h = (h + 블록) * r mod (2^130 - 5)}
     *
     * @param data 데이터 배열
     * @param offset 블록 시작 위치
     * @param highBit 블록 뒤에 붙이는 1 비트 ({@code 1 << 24}). 마지막 불완전 블록은 이미 버퍼에서 붙였으므로 0 이다.
     */
    private void block(byte[] data, int offset, long highBit) {
        long t0 = Bytes.littleEndianToInt(data, offset) & 0xffffffffL;
        long t1 = Bytes.littleEndianToInt(data, offset + 4) & 0xffffffffL;
        long t2 = Bytes.littleEndianToInt(data, offset + 8) & 0xffffffffL;
        long t3 = Bytes.littleEndianToInt(data, offset + 12) & 0xffffffffL;
        h0 += t0 & MASK26;
        h1 += ((t0 >>> 26) | (t1 << 6)) & MASK26;
        h2 += ((t1 >>> 20) | (t2 << 12)) & MASK26;
        h3 += ((t2 >>> 14) | (t3 << 18)) & MASK26;
        h4 += (t3 >>> 8) | highBit;

        long s1 = r1 * 5;
        long s2 = r2 * 5;
        long s3 = r3 * 5;
        long s4 = r4 * 5;
        long d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        long d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        long d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        long d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        long d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        long c = d0 >>> 26;
        h0 = d0 & MASK26;
        d1 += c;
        c = d1 >>> 26;
        h1 = d1 & MASK26;
        d2 += c;
        c = d2 >>> 26;
        h2 = d2 & MASK26;
        d3 += c;
        c = d3 >>> 26;
        h3 = d3 & MASK26;
        d4 += c;
        c = d4 >>> 26;
        h4 = d4 & MASK26;
        h0 += c * 5;
        c = h0 >>> 26;
        h0 &= MASK26;
        h1 += c;
    }
}
