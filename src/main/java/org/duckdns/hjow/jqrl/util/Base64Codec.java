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
 * Base64 인코딩과 디코딩을 제공한다. (RFC 4648)
 * <p>
 * 자바 6 에는 {@code java.util.Base64} 가 없어서 직접 구현하였다.
 * 키를 PEM 으로 바꿀 때 비밀 값이 지나가므로, 문자 표를 인덱스로 조회하지 않고 산술 연산만으로 변환한다.
 * </p>
 * <ul>
 * <li>인코딩 : 표준 알파벳({@code + /})과 패딩({@code =})을 쓴다. URL 안전 알파벳({@code - _})은 패딩 없이 만든다.</li>
 * <li>디코딩 : 표준 알파벳과 URL 안전 알파벳을 모두 받는다. 패딩은 있어도 없어도 된다.
 *     공백, 탭, 줄바꿈은 무시한다. 그 밖의 문자와 잘못된 패딩, 마지막 문자에 남는 0 이 아닌 비트는 거부한다.</li>
 * </ul>
 * <p>사용 예 :</p>
 * <pre>
 * String s = Base64Codec.encode("foobar".getBytes("UTF-8"));   // "Zm9vYmFy"
 * byte[] b = Base64Codec.decode("Zm9v\nYmFy");                 // 줄바꿈은 무시
 * String pemBody = Base64Codec.encode(der, 64, "\n");          // 64자마다 줄바꿈
 * </pre>
 */
public final class Base64Codec {

    /**
     * 인스턴스 생성을 막기 위한 생성자이다. 모든 기능은 정적 메소드로 사용한다.
     */
    private Base64Codec() {
    }

    /**
     * 표준 Base64 로 인코딩한다. 줄바꿈 없이 한 줄로 만들고 패딩을 붙인다.
     *
     * @param data 인코딩할 배열
     * @return Base64 문자열
     * @throws NullPointerException {@code data} 가 {@code null} 인 경우
     */
    public static String encode(byte[] data) {
        return encode(data, false, true, 0, null);
    }

    /**
     * URL 안전 Base64 로 인코딩한다. {@code + /} 대신 {@code - _} 를 쓰고 패딩은 붙이지 않는다.
     *
     * @param data 인코딩할 배열
     * @return URL 안전 Base64 문자열
     * @throws NullPointerException {@code data} 가 {@code null} 인 경우
     */
    public static String encodeUrlSafe(byte[] data) {
        return encode(data, true, false, 0, null);
    }

    /**
     * 표준 Base64 로 인코딩하되, 지정한 글자 수마다 줄바꿈 문자열을 넣는다. PEM 은 64 자, MIME 은 76 자를 쓴다.
     * <p>마지막 줄 뒤에는 줄바꿈을 붙이지 않는다.</p>
     *
     * @param data 인코딩할 배열
     * @param lineLength 한 줄의 글자 수. 4 의 배수이고 0 보다 커야 한다.
     * @param lineSeparator 줄 사이에 넣을 문자열 (예 : {@code "\n"})
     * @return 줄바꿈이 들어간 Base64 문자열
     * @throws NullPointerException {@code data} 또는 {@code lineSeparator} 가 {@code null} 인 경우
     * @throws IllegalArgumentException {@code lineLength} 가 0 이하이거나 4 의 배수가 아닌 경우
     */
    public static String encode(byte[] data, int lineLength, String lineSeparator) {
        if (lineLength <= 0 || lineLength % 4 != 0) {
            throw new IllegalArgumentException("한 줄의 글자 수는 4 의 배수인 양수여야 한다 : " + lineLength);
        }
        if (lineSeparator == null) {
            throw new NullPointerException("lineSeparator");
        }
        return encode(data, false, true, lineLength, lineSeparator);
    }

    /**
     * Base64 문자열을 바이트 배열로 디코딩한다.
     * <p>표준과 URL 안전 알파벳을 모두 받고, 패딩은 선택이다. 공백, 탭, 줄바꿈은 무시한다.</p>
     *
     * @param text 디코딩할 문자열
     * @return 디코딩된 새 배열
     * @throws NullPointerException {@code text} 가 {@code null} 인 경우
     * @throws IllegalArgumentException Base64 형식이 아닌 경우 (잘못된 문자, 잘못된 길이나 패딩,
     *         패딩 뒤의 데이터, 마지막 문자에 남는 0 이 아닌 비트)
     */
    public static byte[] decode(String text) {
        int n = text.length();
        byte[] buf = new byte[n * 3 / 4 + 3];
        int outLen = 0;
        int acc = 0;
        int bits = 0;
        int dataChars = 0;
        int padChars = 0;
        int bad = 0;
        for (int i = 0; i < n; i++) {
            char c = text.charAt(i);
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                continue;
            }
            if (c == '=') {
                padChars++;
                continue;
            }
            if (padChars > 0) {
                Zeroizer.wipe(buf);
                throw new IllegalArgumentException("패딩 문자 뒤에 데이터가 있다.");
            }
            int v = charToValue(c);
            bad |= v;
            acc = (acc << 6) | (v & 0x3F);
            bits += 6;
            dataChars++;
            if (bits >= 8) {
                bits -= 8;
                buf[outLen++] = (byte) (acc >> bits);
                acc &= (1 << bits) - 1;
            }
        }
        boolean structureOk = dataChars % 4 != 1
                && (padChars == 0 || (padChars <= 2 && (dataChars + padChars) % 4 == 0));
        if (bad < 0 || acc != 0 || !structureOk) {
            Zeroizer.wipe(buf);
            throw new IllegalArgumentException("올바른 Base64 문자열이 아니다.");
        }
        byte[] out = Bytes.slice(buf, 0, outLen);
        Zeroizer.wipe(buf);
        return out;
    }

    /**
     * 공통 인코딩 루틴이다.
     *
     * @param data 인코딩할 배열
     * @param urlSafe {@code true} 이면 URL 안전 알파벳을 쓴다.
     * @param padding {@code true} 이면 끝에 {@code =} 패딩을 붙인다.
     * @param lineLength 줄바꿈 간격. 0 이하이면 줄바꿈을 넣지 않는다.
     * @param lineSeparator 줄바꿈 문자열. {@code lineLength} 가 0 이하이면 쓰이지 않는다.
     * @return 인코딩 결과
     */
    private static String encode(byte[] data, boolean urlSafe, boolean padding, int lineLength, String lineSeparator) {
        int fullGroups = data.length / 3;
        int rest = data.length - fullGroups * 3;
        int size = fullGroups * 4;
        if (rest > 0) {
            size += padding ? 4 : rest + 1;
        }
        char[] chars = new char[size];
        int pos = 0;
        for (int i = 0; i < data.length; i += 3) {
            int remain = data.length - i;
            int b0 = data[i] & 0xFF;
            int b1 = remain > 1 ? data[i + 1] & 0xFF : 0;
            int b2 = remain > 2 ? data[i + 2] & 0xFF : 0;
            chars[pos++] = valueToChar(b0 >>> 2, urlSafe);
            chars[pos++] = valueToChar(((b0 & 0x03) << 4) | (b1 >>> 4), urlSafe);
            if (remain > 1) {
                chars[pos++] = valueToChar(((b1 & 0x0F) << 2) | (b2 >>> 6), urlSafe);
            } else if (padding) {
                chars[pos++] = '=';
            }
            if (remain > 2) {
                chars[pos++] = valueToChar(b2 & 0x3F, urlSafe);
            } else if (padding) {
                chars[pos++] = '=';
            }
        }
        String result;
        if (lineLength <= 0 || chars.length <= lineLength) {
            result = new String(chars);
        } else {
            StringBuilder sb = new StringBuilder(chars.length + (chars.length / lineLength) * lineSeparator.length());
            for (int i = 0; i < chars.length; i += lineLength) {
                if (i > 0) {
                    sb.append(lineSeparator);
                }
                sb.append(chars, i, Math.min(lineLength, chars.length - i));
            }
            result = sb.toString();
        }
        Zeroizer.wipe(chars);
        return result;
    }

    /**
     * 6비트 값(0 ~ 63)을 Base64 문자로 바꾼다. 분기 없이 계산한다.
     *
     * @param v 변환할 값 (0 ~ 63)
     * @param urlSafe {@code true} 이면 62, 63 을 {@code - _} 로, 아니면 {@code + /} 로 바꾼다.
     * @return Base64 문자
     */
    private static char valueToChar(int v, boolean urlSafe) {
        int plus = urlSafe ? '-' : '+';
        int slash = urlSafe ? '_' : '/';
        int c = v + 'A';
        c += ConstantTime.ltMask(25, v) & ('a' - 'A' - 26);
        c += ConstantTime.ltMask(51, v) & ('0' - 'a' - 26);
        c += ConstantTime.ltMask(61, v) & (plus - '0' - 10);
        c += ConstantTime.ltMask(62, v) & (slash - plus - 1);
        return (char) c;
    }

    /**
     * Base64 문자를 6비트 값으로 바꾼다. 분기 없이 계산하며, 두 알파벳을 모두 받는다.
     *
     * @param c 변환할 문자
     * @return 0 ~ 63. Base64 문자가 아니면 {@code -1}
     */
    private static int charToValue(int c) {
        int r = -1;
        r += ConstantTime.rangeMask(c, 'A', 'Z') & (c - 'A' + 1);
        r += ConstantTime.rangeMask(c, 'a', 'z') & (c - 'a' + 27);
        r += ConstantTime.rangeMask(c, '0', '9') & (c - '0' + 53);
        r += (ConstantTime.eqMask(c, '+') | ConstantTime.eqMask(c, '-')) & 63;
        r += (ConstantTime.eqMask(c, '/') | ConstantTime.eqMask(c, '_')) & 64;
        return r;
    }
}
