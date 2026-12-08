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

/**
 * 비밀 데이터를 다룰 때 쓰는 상수 시간(constant-time) 연산 모음이다.
 * <p>
 * 비밀 값에 따라 실행 시간이 달라지면 타이밍 공격으로 값이 새어 나갈 수 있다.
 * 이 클래스의 메소드는 값에 의존하는 분기와 배열 인덱스를 쓰지 않는다.
 * 비교나 선택이 필요한 곳에서는 {@code ==}, {@code Arrays.equals}, {@code if} 대신 이 메소드를 쓴다.
 * </p>
 * <p>
 * "마스크(mask)" 는 조건이 참이면 {@code -1}(모든 비트가 1), 거짓이면 {@code 0} 인 정수이다.
 * 마스크는 {@code &}, {@code |}, {@link #select(int, int, int)} 와 함께 써서 분기 없이 조건을 처리한다.
 * </p>
 * <p>사용 예 :</p>
 * <pre>
 * if (ConstantTime.equals(expectedTag, actualTag)) { ... }       // 태그 비교
 * int mask = ConstantTime.eqMask(a, b);                          // a == b 이면 -1
 * int v    = ConstantTime.select(mask, x, y);                    // 마스크가 -1 이면 x, 0 이면 y
 * </pre>
 * <p>
 * 한계 : 자바는 JIT 컴파일러가 코드를 바꿀 수 있어 상수 시간을 언어 차원에서 보장하지 않는다.
 * 이 클래스는 흔한 JVM 에서 비밀 의존 분기가 생기지 않도록 비트 연산만으로 작성되었다.
 * </p>
 */
public final class ConstantTime {

    /**
     * 인스턴스 생성을 막기 위한 생성자이다. 모든 기능은 정적 메소드로 사용한다.
     */
    private ConstantTime() {
    }

    /**
     * 두 정수가 같은지를 마스크로 반환한다.
     *
     * @param a 첫째 값
     * @param b 둘째 값
     * @return {@code a == b} 이면 {@code -1}, 아니면 {@code 0}
     */
    public static int eqMask(int a, int b) {
        int x = a ^ b;
        return ((x | -x) >> 31) ^ -1;
    }

    /**
     * 첫째 정수가 둘째보다 작은지를 마스크로 반환한다. 부호 있는 정수 비교이며 모든 int 값에서 정확하다.
     *
     * @param a 첫째 값
     * @param b 둘째 값
     * @return {@code a < b} 이면 {@code -1}, 아니면 {@code 0}
     */
    public static int ltMask(int a, int b) {
        return (int) (((long) a - (long) b) >> 63);
    }

    /**
     * 값이 닫힌 구간 {@code [lo, hi]} 안에 있는지를 마스크로 반환한다.
     *
     * @param v 검사할 값
     * @param lo 구간의 하한 (포함)
     * @param hi 구간의 상한 (포함)
     * @return {@code lo <= v <= hi} 이면 {@code -1}, 아니면 {@code 0}
     */
    public static int rangeMask(int v, int lo, int hi) {
        return ~ltMask(v, lo) & ~ltMask(hi, v);
    }

    /**
     * 마스크에 따라 두 정수 중 하나를 고른다.
     *
     * @param mask {@code -1} 또는 {@code 0} 인 마스크. 다른 값을 주면 비트 단위로 섞인 결과가 나온다.
     * @param a 마스크가 {@code -1} 일 때 반환할 값
     * @param b 마스크가 {@code 0} 일 때 반환할 값
     * @return 마스크가 {@code -1} 이면 {@code a}, {@code 0} 이면 {@code b}
     */
    public static int select(int mask, int a, int b) {
        return b ^ (mask & (a ^ b));
    }

    /**
     * 마스크에 따라 같은 길이의 두 바이트 배열 중 하나를 골라 새 배열로 반환한다.
     * <p>
     * 어느 쪽이 선택되었는지와 상관없이 두 배열을 모두 끝까지 읽는다.
     * ML-KEM 의 암묵적 거부(implicit rejection)처럼 비밀 조건으로 결과를 바꿔야 할 때 쓴다.
     * </p>
     *
     * @param mask {@code -1} 또는 {@code 0} 인 마스크
     * @param a 마스크가 {@code -1} 일 때 선택되는 배열
     * @param b 마스크가 {@code 0} 일 때 선택되는 배열 ({@code a} 와 길이가 같아야 한다)
     * @return 선택된 배열의 복사본
     * @throws NullPointerException 배열이 {@code null} 인 경우
     * @throws IllegalArgumentException 두 배열의 길이가 다른 경우
     */
    public static byte[] select(int mask, byte[] a, byte[] b) {
        if (a.length != b.length) {
            throw new IllegalArgumentException("두 배열의 길이가 달라 선택할 수 없다 : " + a.length + ", " + b.length);
        }
        byte[] out = new byte[a.length];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) (b[i] ^ (mask & (a[i] ^ b[i])));
        }
        return out;
    }

    /**
     * 두 바이트 배열의 내용이 같은지 상수 시간으로 비교한다.
     * <p>
     * 길이는 비밀이 아니라고 보고, 길이가 다르면 바로 {@code false} 를 반환한다.
     * 길이가 같으면 내용이 어디서 달라지는지와 상관없이 끝까지 모두 비교한다.
     * </p>
     *
     * @param a 첫째 배열
     * @param b 둘째 배열
     * @return 길이와 내용이 모두 같으면 {@code true}
     * @throws NullPointerException 배열이 {@code null} 인 경우
     */
    public static boolean equals(byte[] a, byte[] b) {
        if (a.length != b.length) {
            return false;
        }
        return equals(a, 0, b, 0, a.length);
    }

    /**
     * 두 바이트 배열의 일부 구간이 같은지 상수 시간으로 비교한다.
     *
     * @param a 첫째 배열
     * @param aOff 첫째 배열에서 비교를 시작할 위치
     * @param b 둘째 배열
     * @param bOff 둘째 배열에서 비교를 시작할 위치
     * @param len 비교할 바이트 수
     * @return 구간의 내용이 모두 같으면 {@code true}
     * @throws NullPointerException 배열이 {@code null} 인 경우
     * @throws IndexOutOfBoundsException 구간이 배열 범위를 벗어난 경우
     */
    public static boolean equals(byte[] a, int aOff, byte[] b, int bOff, int len) {
        Bytes.checkRange(a.length, aOff, len);
        Bytes.checkRange(b.length, bOff, len);
        int diff = 0;
        for (int i = 0; i < len; i++) {
            diff |= a[aOff + i] ^ b[bOff + i];
        }
        return diff == 0;
    }
}
