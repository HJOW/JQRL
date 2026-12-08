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
 * {@link Bytes} 의 배열 처리와 엔디언 변환을 검증하는 테스트이다.
 */
public class BytesTest {

    /**
     * JUnit 이 테스트 인스턴스를 만들 때 사용하는 기본 생성자이다. 직접 호출하지 않는다.
     */
    public BytesTest() {
    }

    /**
     * 배열 여러 개를 순서대로 이어 붙이는지, 입력을 바꾸지 않는지 확인한다.
     */
    @Test
    public void concatJoinsInOrder() {
        byte[] a = {1, 2};
        byte[] b = {};
        byte[] c = {3};
        assertArrayEquals(new byte[] {1, 2, 3}, Bytes.concat(a, b, c));
        assertArrayEquals(new byte[] {1, 2}, a);
        assertEquals(0, Bytes.concat().length);
    }

    /**
     * 구간 복사가 새 배열을 만들고 범위 오류를 거부하는지 확인한다.
     */
    @Test
    public void sliceCopiesRangeAndChecksBounds() {
        byte[] src = {0, 1, 2, 3, 4};
        byte[] part = Bytes.slice(src, 1, 3);
        assertArrayEquals(new byte[] {1, 2, 3}, part);
        part[0] = 99;
        assertEquals(1, src[1]);
        assertEquals(0, Bytes.slice(src, 5, 0).length);
        assertRangeRejected(src, -1, 1);
        assertRangeRejected(src, 0, 6);
        assertRangeRejected(src, 4, 2);
        assertRangeRejected(src, 0, -1);
    }

    /**
     * 정수 넘침이 생기는 큰 값에서도 범위 검사가 올바르게 거부하는지 확인한다.
     */
    @Test
    public void checkRangeSurvivesOverflow() {
        try {
            Bytes.checkRange(10, Integer.MAX_VALUE, 2);
            fail("범위 오류가 나야 한다");
        } catch (IndexOutOfBoundsException expected) {
            // 정상
        }
        Bytes.checkRange(10, 10, 0);
        Bytes.checkRange(10, 0, 10);
    }

    /**
     * XOR 결과와 길이 불일치 거부를 확인한다.
     */
    @Test
    public void xorCombinesBytes() {
        byte[] r = Bytes.xor(new byte[] {(byte) 0xFF, 0x0F, 0x00}, new byte[] {0x0F, (byte) 0xF0, 0x00});
        assertArrayEquals(new byte[] {(byte) 0xF0, (byte) 0xFF, 0x00}, r);
        try {
            Bytes.xor(new byte[1], new byte[2]);
            fail("길이가 다르면 거부해야 한다");
        } catch (IllegalArgumentException expected) {
            // 정상
        }
    }

    /**
     * 4바이트 정수의 빅/리틀 엔디언 읽기와 쓰기가 서로 맞는지 확인한다.
     */
    @Test
    public void intEndianConversion() {
        byte[] seq = {1, 2, 3, 4};
        assertEquals(0x01020304, Bytes.bigEndianToInt(seq, 0));
        assertEquals(0x04030201, Bytes.littleEndianToInt(seq, 0));
        assertArrayEquals(seq, Bytes.intToBigEndian(0x01020304));
        assertArrayEquals(seq, Bytes.intToLittleEndian(0x04030201));
        assertEquals(-1, Bytes.bigEndianToInt(new byte[] {(byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF}, 0));
        assertEquals(Integer.MIN_VALUE, Bytes.bigEndianToInt(new byte[] {(byte) 0x80, 0, 0, 0}, 0));
        byte[] buf = new byte[6];
        Bytes.intToBigEndian(0xA1B2C3D4, buf, 1);
        assertArrayEquals(new byte[] {0, (byte) 0xA1, (byte) 0xB2, (byte) 0xC3, (byte) 0xD4, 0}, buf);
        assertEquals(0xA1B2C3D4, Bytes.bigEndianToInt(buf, 1));
        Bytes.intToLittleEndian(0xA1B2C3D4, buf, 2);
        assertEquals(0xA1B2C3D4, Bytes.littleEndianToInt(buf, 2));
    }

    /**
     * 8바이트 long 의 빅/리틀 엔디언 읽기와 쓰기가 서로 맞는지 확인한다.
     */
    @Test
    public void longEndianConversion() {
        byte[] seq = {1, 2, 3, 4, 5, 6, 7, 8};
        assertEquals(0x0102030405060708L, Bytes.bigEndianToLong(seq, 0));
        assertEquals(0x0807060504030201L, Bytes.littleEndianToLong(seq, 0));
        assertArrayEquals(seq, Bytes.longToBigEndian(0x0102030405060708L));
        assertArrayEquals(seq, Bytes.longToLittleEndian(0x0807060504030201L));
        long[] samples = {0L, -1L, Long.MIN_VALUE, Long.MAX_VALUE, 0x123456789ABCDEF0L};
        for (int i = 0; i < samples.length; i++) {
            assertEquals(samples[i], Bytes.bigEndianToLong(Bytes.longToBigEndian(samples[i]), 0));
            assertEquals(samples[i], Bytes.littleEndianToLong(Bytes.longToLittleEndian(samples[i]), 0));
        }
        byte[] buf = new byte[10];
        Bytes.longToBigEndian(0x1122334455667788L, buf, 1);
        assertEquals(0x1122334455667788L, Bytes.bigEndianToLong(buf, 1));
        Bytes.longToLittleEndian(0x1122334455667788L, buf, 2);
        assertEquals(0x1122334455667788L, Bytes.littleEndianToLong(buf, 2));
    }

    /**
     * 구간 복사가 주어진 범위를 거부하는지 확인하는 보조 메소드이다.
     *
     * @param src 원본 배열
     * @param off 시작 위치
     * @param len 길이
     */
    private static void assertRangeRejected(byte[] src, int off, int len) {
        try {
            Bytes.slice(src, off, len);
            fail("범위 오류가 나야 한다 : " + off + ", " + len);
        } catch (IndexOutOfBoundsException expected) {
            // 정상
        }
    }
}
