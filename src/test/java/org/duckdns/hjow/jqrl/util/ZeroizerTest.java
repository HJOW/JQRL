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

import org.junit.Test;

/**
 * {@link Zeroizer} 가 모든 배열 형식을 0 으로 지우고 {@code null} 을 허용하는지 검증하는 테스트이다.
 */
public class ZeroizerTest {

    /**
     * JUnit 이 테스트 인스턴스를 만들 때 사용하는 기본 생성자이다. 직접 호출하지 않는다.
     */
    public ZeroizerTest() {
    }

    /**
     * 각 기본형 배열이 0 으로 채워지는지 확인한다.
     */
    @Test
    public void wipesPrimitiveArrays() {
        byte[] b = {1, 2, 3};
        int[] i = {1, -1, Integer.MAX_VALUE};
        long[] l = {1L, -1L, Long.MIN_VALUE};
        char[] c = {'a', 'b', '￿'};
        Zeroizer.wipe(b);
        Zeroizer.wipe(i);
        Zeroizer.wipe(l);
        Zeroizer.wipe(c);
        assertArrayEquals(new byte[3], b);
        assertArrayEquals(new int[3], i);
        assertArrayEquals(new long[3], l);
        assertArrayEquals(new char[3], c);
    }

    /**
     * 2차원 배열이 안쪽까지 지워지고, 안쪽 {@code null} 도 허용하는지 확인한다.
     */
    @Test
    public void wipesNestedArrays() {
        byte[] x = {1, 2};
        byte[] y = {3};
        byte[][] nested = {x, null, y};
        Zeroizer.wipe(nested);
        assertArrayEquals(new byte[2], x);
        assertArrayEquals(new byte[1], y);
    }

    /**
     * {@code null} 을 주어도 예외 없이 지나가는지 확인한다.
     */
    @Test
    public void nullIsIgnored() {
        Zeroizer.wipe((byte[]) null);
        Zeroizer.wipe((int[]) null);
        Zeroizer.wipe((long[]) null);
        Zeroizer.wipe((char[]) null);
        Zeroizer.wipe((byte[][]) null);
    }
}
