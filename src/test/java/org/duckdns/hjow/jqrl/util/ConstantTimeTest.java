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
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotSame;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import org.junit.Test;

/**
 * {@link ConstantTime} 의 비교와 선택이 일반 연산과 같은 결과를 내는지 검증하는 테스트이다.
 * (시간이 일정한지는 이 테스트로 확인할 수 없다. 여기서는 결과의 정확성만 본다.)
 */
public class ConstantTimeTest {

    /**
     * 경계값을 포함한 정수 표본이다.
     */
    private static final int[] SAMPLES = {
        Integer.MIN_VALUE, Integer.MIN_VALUE + 1, -65536, -2, -1, 0, 1, 2, 9, 10, 255, 65535,
        Integer.MAX_VALUE - 1, Integer.MAX_VALUE
    };

    /**
     * JUnit 이 테스트 인스턴스를 만들 때 사용하는 기본 생성자이다. 직접 호출하지 않는다.
     */
    public ConstantTimeTest() {
    }

    /**
     * 같음 마스크가 모든 표본 쌍에서 {@code ==} 와 같은 결과를 내는지 확인한다.
     */
    @Test
    public void eqMaskMatchesEquality() {
        for (int i = 0; i < SAMPLES.length; i++) {
            for (int j = 0; j < SAMPLES.length; j++) {
                int expected = SAMPLES[i] == SAMPLES[j] ? -1 : 0;
                assertEquals(expected, ConstantTime.eqMask(SAMPLES[i], SAMPLES[j]));
            }
        }
    }

    /**
     * 작음 마스크가 모든 표본 쌍에서 {@code <} 와 같은 결과를 내는지 확인한다. 넘침이 생기는 쌍을 포함한다.
     */
    @Test
    public void ltMaskMatchesComparison() {
        for (int i = 0; i < SAMPLES.length; i++) {
            for (int j = 0; j < SAMPLES.length; j++) {
                int expected = SAMPLES[i] < SAMPLES[j] ? -1 : 0;
                assertEquals(SAMPLES[i] + " < " + SAMPLES[j], expected, ConstantTime.ltMask(SAMPLES[i], SAMPLES[j]));
            }
        }
    }

    /**
     * 구간 마스크가 구간 안과 경계 바깥에서 올바른지 확인한다.
     */
    @Test
    public void rangeMaskMatchesRange() {
        for (int v = -3; v <= 15; v++) {
            int expected = v >= 2 && v <= 9 ? -1 : 0;
            assertEquals("v=" + v, expected, ConstantTime.rangeMask(v, 2, 9));
        }
        assertEquals(-1, ConstantTime.rangeMask(Integer.MIN_VALUE, Integer.MIN_VALUE, Integer.MAX_VALUE));
        assertEquals(-1, ConstantTime.rangeMask(Integer.MAX_VALUE, Integer.MIN_VALUE, Integer.MAX_VALUE));
        assertEquals(0, ConstantTime.rangeMask(Integer.MAX_VALUE, 0, Integer.MAX_VALUE - 1));
    }

    /**
     * 정수 선택이 마스크에 따라 올바른 값을 고르는지 확인한다.
     */
    @Test
    public void selectIntChoosesByMask() {
        assertEquals(7, ConstantTime.select(-1, 7, 9));
        assertEquals(9, ConstantTime.select(0, 7, 9));
        assertEquals(Integer.MIN_VALUE, ConstantTime.select(-1, Integer.MIN_VALUE, Integer.MAX_VALUE));
        assertEquals(Integer.MAX_VALUE, ConstantTime.select(0, Integer.MIN_VALUE, Integer.MAX_VALUE));
    }

    /**
     * 배열 선택이 마스크에 따라 올바른 배열의 복사본을 돌려주는지 확인한다.
     */
    @Test
    public void selectBytesChoosesByMask() {
        byte[] a = {1, 2, 3};
        byte[] b = {(byte) 0xFF, 0, (byte) 0x80};
        byte[] first = ConstantTime.select(-1, a, b);
        byte[] second = ConstantTime.select(0, a, b);
        assertArrayEquals(a, first);
        assertArrayEquals(b, second);
        assertNotSame(a, first);
        assertNotSame(b, second);
        try {
            ConstantTime.select(-1, new byte[1], new byte[2]);
            fail("길이가 다르면 거부해야 한다");
        } catch (IllegalArgumentException expected) {
            // 정상
        }
    }

    /**
     * 배열 비교가 길이, 첫 바이트 차이, 마지막 바이트 차이, 한 비트 차이를 모두 구분하는지 확인한다.
     */
    @Test
    public void equalsDetectsAnyDifference() {
        byte[] base = new byte[32];
        for (int i = 0; i < base.length; i++) {
            base[i] = (byte) (i * 7 + 3);
        }
        assertTrue(ConstantTime.equals(base, base.clone()));
        assertTrue(ConstantTime.equals(new byte[0], new byte[0]));
        assertFalse(ConstantTime.equals(base, new byte[31]));
        for (int i = 0; i < base.length; i++) {
            for (int bit = 0; bit < 8; bit++) {
                byte[] other = base.clone();
                other[i] ^= 1 << bit;
                assertFalse("위치 " + i + " 비트 " + bit, ConstantTime.equals(base, other));
            }
        }
    }

    /**
     * 구간 비교가 지정한 구간만 비교하고 범위 오류를 거부하는지 확인한다.
     */
    @Test
    public void rangeEqualsComparesOnlyTheRange() {
        byte[] a = {9, 1, 2, 3, 9};
        byte[] b = {7, 7, 1, 2, 3};
        assertTrue(ConstantTime.equals(a, 1, b, 2, 3));
        assertFalse(ConstantTime.equals(a, 0, b, 2, 3));
        assertTrue(ConstantTime.equals(a, 0, b, 0, 0));
        try {
            ConstantTime.equals(a, 3, b, 0, 3);
            fail("범위 오류가 나야 한다");
        } catch (IndexOutOfBoundsException expected) {
            // 정상
        }
    }
}
