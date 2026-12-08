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
 * 바이트 배열과 16진수 문자열 사이의 변환을 제공한다.
 * <p>
 * 변환은 문자 표를 배열 인덱스로 조회하지 않고 산술 연산만으로 하므로, 키처럼 비밀 값을 변환해도
 * 값에 따라 접근하는 메모리 위치가 달라지지 않는다.
 * </p>
 * <p>사용 예 :</p>
 * <pre>
 * String s = Hex.encode(new byte[] {0x0A, (byte) 0xFF});   // "0aff"
 * byte[] b = Hex.decode("0AFF");                           // 대소문자 모두 허용
 * </pre>
 */
public final class Hex {

    /**
     * 인스턴스 생성을 막기 위한 생성자이다. 모든 기능은 정적 메소드로 사용한다.
     */
    private Hex() {
    }

    /**
     * 바이트 배열 전체를 소문자 16진수 문자열로 바꾼다.
     *
     * @param data 변환할 배열
     * @return 길이가 {@code data.length * 2} 인 소문자 16진수 문자열
     * @throws NullPointerException {@code data} 가 {@code null} 인 경우
     */
    public static String encode(byte[] data) {
        return encode(data, 0, data.length);
    }

    /**
     * 바이트 배열의 한 구간을 소문자 16진수 문자열로 바꾼다.
     *
     * @param data 변환할 배열
     * @param offset 변환을 시작할 위치
     * @param length 변환할 바이트 수
     * @return 길이가 {@code length * 2} 인 소문자 16진수 문자열
     * @throws NullPointerException {@code data} 가 {@code null} 인 경우
     * @throws IndexOutOfBoundsException 구간이 배열 범위를 벗어난 경우
     */
    public static String encode(byte[] data, int offset, int length) {
        Bytes.checkRange(data.length, offset, length);
        char[] out = new char[length * 2];
        for (int i = 0; i < length; i++) {
            int b = data[offset + i] & 0xFF;
            out[2 * i] = nibbleToChar(b >>> 4);
            out[2 * i + 1] = nibbleToChar(b & 0x0F);
        }
        String result = new String(out);
        Zeroizer.wipe(out);
        return result;
    }

    /**
     * 16진수 문자열을 바이트 배열로 바꾼다.
     * <p>대문자와 소문자를 모두 받는다. 공백, 접두어({@code 0x}), 구분자는 허용하지 않는다.</p>
     *
     * @param hex 변환할 문자열. 길이가 짝수이고 {@code 0-9, a-f, A-F} 로만 이루어져야 한다.
     * @return 변환된 새 배열 (길이는 {@code hex.length() / 2})
     * @throws NullPointerException {@code hex} 가 {@code null} 인 경우
     * @throws IllegalArgumentException 길이가 홀수이거나 16진수가 아닌 문자가 있는 경우
     */
    public static byte[] decode(String hex) {
        int len = hex.length();
        if ((len & 1) != 0) {
            throw new IllegalArgumentException("16진수 문자열의 길이는 짝수여야 한다 : " + len);
        }
        byte[] out = new byte[len / 2];
        int bad = 0;
        for (int i = 0; i < out.length; i++) {
            int hi = charToNibble(hex.charAt(2 * i));
            int lo = charToNibble(hex.charAt(2 * i + 1));
            bad |= hi | lo;
            out[i] = (byte) ((hi << 4) | lo);
        }
        if (bad < 0) {
            Zeroizer.wipe(out);
            throw new IllegalArgumentException("16진수가 아닌 문자가 포함되어 있다.");
        }
        return out;
    }

    /**
     * 0 이상 15 이하의 값을 소문자 16진수 문자로 바꾼다. 분기 없이 계산한다.
     *
     * @param v 변환할 값 (0 ~ 15)
     * @return {@code '0'-'9'} 또는 {@code 'a'-'f'}
     */
    private static char nibbleToChar(int v) {
        return (char) (v + '0' + (ConstantTime.ltMask(9, v) & ('a' - '0' - 10)));
    }

    /**
     * 16진수 문자 하나를 0 이상 15 이하의 값으로 바꾼다. 분기 없이 계산한다.
     *
     * @param c 변환할 문자
     * @return 0 ~ 15. 16진수 문자가 아니면 {@code -1}
     */
    private static int charToNibble(int c) {
        int r = -1;
        r += ConstantTime.rangeMask(c, '0', '9') & (c - '0' + 1);
        r += ConstantTime.rangeMask(c, 'a', 'f') & (c - 'a' + 11);
        r += ConstantTime.rangeMask(c, 'A', 'F') & (c - 'A' + 11);
        return r;
    }
}
