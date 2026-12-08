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
 * 바이트 배열 처리용 정적 유틸리티이다.
 * <p>
 * 배열 결합, 부분 복사, XOR, 정수와 바이트 배열 사이의 빅/리틀 엔디언 변환을 제공한다.
 * 모든 메소드는 상태가 없어 여러 스레드에서 동시에 호출해도 안전하다.
 * </p>
 * <p>사용 예 :</p>
 * <pre>
 * byte[] all  = Bytes.concat(header, body);
 * byte[] tail = Bytes.slice(all, 4, 8);               // 4번째부터 8바이트 복사
 * byte[] be   = Bytes.intToBigEndian(0x01020304);     // {1, 2, 3, 4}
 * int    v    = Bytes.littleEndianToInt(le, 0);
 * </pre>
 */
public final class Bytes {

    /**
     * 길이가 0 인 바이트 배열이다. 빈 값이 필요할 때 매번 배열을 만들지 않고 이 상수를 쓴다.
     * <p>길이가 0 이므로 내용을 바꿀 수 없다.</p>
     */
    public static final byte[] EMPTY = new byte[0];

    /**
     * 인스턴스 생성을 막기 위한 생성자이다. 모든 기능은 정적 메소드로 사용한다.
     */
    private Bytes() {
    }

    /**
     * 여러 바이트 배열을 순서대로 이어 붙인 새 배열을 반환한다.
     * <p>입력 배열은 바뀌지 않는다. 인자를 하나도 주지 않으면 길이 0 인 새 배열을 반환한다.</p>
     *
     * @param arrays 이어 붙일 배열들. 각 요소는 {@code null} 이면 안 된다.
     * @return 이어 붙인 새 배열
     * @throws NullPointerException {@code arrays} 또는 그 요소가 {@code null} 인 경우
     */
    public static byte[] concat(byte[]... arrays) {
        int total = 0;
        for (int i = 0; i < arrays.length; i++) {
            total += arrays[i].length;
        }
        byte[] out = new byte[total];
        int pos = 0;
        for (int i = 0; i < arrays.length; i++) {
            System.arraycopy(arrays[i], 0, out, pos, arrays[i].length);
            pos += arrays[i].length;
        }
        return out;
    }

    /**
     * 배열의 한 구간이 유효한지 검사한다. 구간이 배열 범위를 벗어나면 예외를 던진다.
     * <p>{@code offset + length} 의 정수 넘침이 생기지 않도록 계산한다.</p>
     *
     * @param arrayLength 배열의 전체 길이
     * @param offset 구간의 시작 위치. 0 이상이어야 한다.
     * @param length 구간의 길이. 0 이상이어야 한다.
     * @throws IndexOutOfBoundsException 구간이 {@code 0 ~ arrayLength} 범위를 벗어난 경우
     */
    public static void checkRange(int arrayLength, int offset, int length) {
        if (offset < 0 || length < 0 || offset > arrayLength - length) {
            throw new IndexOutOfBoundsException("범위 오류 : 배열 길이=" + arrayLength + ", offset=" + offset + ", length=" + length);
        }
    }

    /**
     * 배열의 한 구간을 새 배열로 복사한다.
     *
     * @param src 원본 배열
     * @param offset 복사를 시작할 위치
     * @param length 복사할 바이트 수
     * @return 복사한 새 배열 (길이는 {@code length})
     * @throws NullPointerException {@code src} 가 {@code null} 인 경우
     * @throws IndexOutOfBoundsException 구간이 배열 범위를 벗어난 경우
     */
    public static byte[] slice(byte[] src, int offset, int length) {
        checkRange(src.length, offset, length);
        byte[] out = new byte[length];
        System.arraycopy(src, offset, out, 0, length);
        return out;
    }

    /**
     * 같은 길이의 두 배열을 바이트 단위로 XOR 한 새 배열을 반환한다.
     * <p>비밀 값에 의존하는 분기가 없으므로 비밀 데이터에도 쓸 수 있다. 입력 배열은 바뀌지 않는다.</p>
     *
     * @param a 첫째 배열
     * @param b 둘째 배열 ({@code a} 와 길이가 같아야 한다)
     * @return {@code a[i] ^ b[i]} 로 이루어진 새 배열
     * @throws NullPointerException 인자가 {@code null} 인 경우
     * @throws IllegalArgumentException 두 배열의 길이가 다른 경우
     */
    public static byte[] xor(byte[] a, byte[] b) {
        if (a.length != b.length) {
            throw new IllegalArgumentException("두 배열의 길이가 달라 XOR 할 수 없다 : " + a.length + ", " + b.length);
        }
        byte[] out = new byte[a.length];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) (a[i] ^ b[i]);
        }
        return out;
    }

    /**
     * 배열의 지정한 위치에서 4바이트를 빅 엔디언 정수로 읽는다.
     *
     * @param b 읽을 배열
     * @param off 읽기 시작 위치 ({@code off + 4 <= b.length} 이어야 한다)
     * @return 읽은 정수
     * @throws ArrayIndexOutOfBoundsException 범위가 배열을 벗어난 경우
     */
    public static int bigEndianToInt(byte[] b, int off) {
        return ((b[off] & 0xFF) << 24)
                | ((b[off + 1] & 0xFF) << 16)
                | ((b[off + 2] & 0xFF) << 8)
                | (b[off + 3] & 0xFF);
    }

    /**
     * 배열의 지정한 위치에서 4바이트를 리틀 엔디언 정수로 읽는다.
     *
     * @param b 읽을 배열
     * @param off 읽기 시작 위치 ({@code off + 4 <= b.length} 이어야 한다)
     * @return 읽은 정수
     * @throws ArrayIndexOutOfBoundsException 범위가 배열을 벗어난 경우
     */
    public static int littleEndianToInt(byte[] b, int off) {
        return (b[off] & 0xFF)
                | ((b[off + 1] & 0xFF) << 8)
                | ((b[off + 2] & 0xFF) << 16)
                | ((b[off + 3] & 0xFF) << 24);
    }

    /**
     * 배열의 지정한 위치에서 8바이트를 빅 엔디언 long 으로 읽는다.
     *
     * @param b 읽을 배열
     * @param off 읽기 시작 위치 ({@code off + 8 <= b.length} 이어야 한다)
     * @return 읽은 값
     * @throws ArrayIndexOutOfBoundsException 범위가 배열을 벗어난 경우
     */
    public static long bigEndianToLong(byte[] b, int off) {
        return ((bigEndianToInt(b, off) & 0xFFFFFFFFL) << 32) | (bigEndianToInt(b, off + 4) & 0xFFFFFFFFL);
    }

    /**
     * 배열의 지정한 위치에서 8바이트를 리틀 엔디언 long 으로 읽는다.
     *
     * @param b 읽을 배열
     * @param off 읽기 시작 위치 ({@code off + 8 <= b.length} 이어야 한다)
     * @return 읽은 값
     * @throws ArrayIndexOutOfBoundsException 범위가 배열을 벗어난 경우
     */
    public static long littleEndianToLong(byte[] b, int off) {
        return (littleEndianToInt(b, off) & 0xFFFFFFFFL) | ((littleEndianToInt(b, off + 4) & 0xFFFFFFFFL) << 32);
    }

    /**
     * 정수를 빅 엔디언 4바이트로 배열의 지정한 위치에 쓴다.
     *
     * @param v 쓸 값
     * @param out 결과를 쓸 배열
     * @param off 쓰기 시작 위치 ({@code off + 4 <= out.length} 이어야 한다)
     * @throws ArrayIndexOutOfBoundsException 범위가 배열을 벗어난 경우
     */
    public static void intToBigEndian(int v, byte[] out, int off) {
        out[off] = (byte) (v >>> 24);
        out[off + 1] = (byte) (v >>> 16);
        out[off + 2] = (byte) (v >>> 8);
        out[off + 3] = (byte) v;
    }

    /**
     * 정수를 빅 엔디언 4바이트 새 배열로 변환한다.
     *
     * @param v 변환할 값
     * @return 길이 4 인 새 배열
     */
    public static byte[] intToBigEndian(int v) {
        byte[] out = new byte[4];
        intToBigEndian(v, out, 0);
        return out;
    }

    /**
     * 정수를 리틀 엔디언 4바이트로 배열의 지정한 위치에 쓴다.
     *
     * @param v 쓸 값
     * @param out 결과를 쓸 배열
     * @param off 쓰기 시작 위치 ({@code off + 4 <= out.length} 이어야 한다)
     * @throws ArrayIndexOutOfBoundsException 범위가 배열을 벗어난 경우
     */
    public static void intToLittleEndian(int v, byte[] out, int off) {
        out[off] = (byte) v;
        out[off + 1] = (byte) (v >>> 8);
        out[off + 2] = (byte) (v >>> 16);
        out[off + 3] = (byte) (v >>> 24);
    }

    /**
     * 정수를 리틀 엔디언 4바이트 새 배열로 변환한다.
     *
     * @param v 변환할 값
     * @return 길이 4 인 새 배열
     */
    public static byte[] intToLittleEndian(int v) {
        byte[] out = new byte[4];
        intToLittleEndian(v, out, 0);
        return out;
    }

    /**
     * long 값을 빅 엔디언 8바이트로 배열의 지정한 위치에 쓴다.
     *
     * @param v 쓸 값
     * @param out 결과를 쓸 배열
     * @param off 쓰기 시작 위치 ({@code off + 8 <= out.length} 이어야 한다)
     * @throws ArrayIndexOutOfBoundsException 범위가 배열을 벗어난 경우
     */
    public static void longToBigEndian(long v, byte[] out, int off) {
        intToBigEndian((int) (v >>> 32), out, off);
        intToBigEndian((int) v, out, off + 4);
    }

    /**
     * long 값을 빅 엔디언 8바이트 새 배열로 변환한다.
     *
     * @param v 변환할 값
     * @return 길이 8 인 새 배열
     */
    public static byte[] longToBigEndian(long v) {
        byte[] out = new byte[8];
        longToBigEndian(v, out, 0);
        return out;
    }

    /**
     * long 값을 리틀 엔디언 8바이트로 배열의 지정한 위치에 쓴다.
     *
     * @param v 쓸 값
     * @param out 결과를 쓸 배열
     * @param off 쓰기 시작 위치 ({@code off + 8 <= out.length} 이어야 한다)
     * @throws ArrayIndexOutOfBoundsException 범위가 배열을 벗어난 경우
     */
    public static void longToLittleEndian(long v, byte[] out, int off) {
        intToLittleEndian((int) v, out, off);
        intToLittleEndian((int) (v >>> 32), out, off + 4);
    }

    /**
     * long 값을 리틀 엔디언 8바이트 새 배열로 변환한다.
     *
     * @param v 변환할 값
     * @return 길이 8 인 새 배열
     */
    public static byte[] longToLittleEndian(long v) {
        byte[] out = new byte[8];
        longToLittleEndian(v, out, 0);
        return out;
    }
}
