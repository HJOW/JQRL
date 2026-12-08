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
package org.duckdns.hjow.jqrl.asn1;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;

/**
 * 객체 식별자(OID)의 점 표기 문자열과 DER 내용 바이트 사이의 변환을 제공한다.
 * <p>
 * 점 표기는 {@code "2.16.840.1.101.3.4.4.2"} 와 같은 형식이다.
 * 아크(arc) 값의 크기 제한이 없도록 {@link BigInteger} 로 계산한다.
 * </p>
 * <p>사용 예 :</p>
 * <pre>
 * byte[] contents = Oid.encodeContents("1.2.840.113549.1.1.1");   // 2A 86 48 86 F7 0D 01 01 01
 * String oid      = Oid.decodeContents(contents);                 // "1.2.840.113549.1.1.1"
 * </pre>
 * <p>태그와 길이까지 붙인 완성된 요소가 필요하면 {@link Der#objectIdentifier(String)} 을 쓴다.</p>
 */
public final class Oid {

    /**
     * 인스턴스 생성을 막기 위한 생성자이다. 모든 기능은 정적 메소드로 사용한다.
     */
    private Oid() {
    }

    /**
     * 점 표기 OID 를 DER 내용 바이트(태그와 길이를 제외한 값)로 바꾼다.
     *
     * @param oid 점 표기 OID. 아크가 2개 이상이고, 각 아크는 앞에 불필요한 0 이 없는 10진수여야 한다.
     *        첫 아크는 0 ~ 2 이고, 첫 아크가 0 또는 1 이면 둘째 아크는 39 이하여야 한다.
     * @return DER 내용 바이트
     * @throws NullPointerException {@code oid} 가 {@code null} 인 경우
     * @throws IllegalArgumentException OID 형식이 올바르지 않은 경우
     */
    public static byte[] encodeContents(String oid) {
        String[] parts = oid.split("\\.", -1);
        if (parts.length < 2) {
            throw new IllegalArgumentException("OID 는 아크가 2개 이상이어야 한다 : " + oid);
        }
        BigInteger[] arcs = new BigInteger[parts.length];
        for (int i = 0; i < parts.length; i++) {
            arcs[i] = parseArc(parts[i], oid);
        }
        if (arcs[0].compareTo(BigInteger.valueOf(2)) > 0) {
            throw new IllegalArgumentException("OID 의 첫 아크는 0, 1, 2 중 하나여야 한다 : " + oid);
        }
        if (arcs[0].intValue() < 2 && arcs[1].compareTo(BigInteger.valueOf(39)) > 0) {
            throw new IllegalArgumentException("첫 아크가 0 또는 1 이면 둘째 아크는 39 이하여야 한다 : " + oid);
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeBase128(out, arcs[0].multiply(BigInteger.valueOf(40)).add(arcs[1]));
        for (int i = 2; i < arcs.length; i++) {
            writeBase128(out, arcs[i]);
        }
        return out.toByteArray();
    }

    /**
     * DER 내용 바이트(태그와 길이를 제외한 값)를 점 표기 OID 로 바꾼다.
     *
     * @param contents DER 내용 바이트
     * @return 점 표기 OID
     * @throws NullPointerException {@code contents} 가 {@code null} 인 경우
     * @throws Asn1Exception 내용이 비어 있거나, 아크가 최소 길이로 인코딩되지 않았거나, 중간에 끝난 경우
     */
    public static String decodeContents(byte[] contents) throws Asn1Exception {
        if (contents.length == 0) {
            throw new Asn1Exception("OID 의 내용이 비어 있다.");
        }
        StringBuilder sb = new StringBuilder();
        BigInteger current = BigInteger.ZERO;
        boolean subStart = true;
        boolean first = true;
        for (int i = 0; i < contents.length; i++) {
            int b = contents[i] & 0xFF;
            if (subStart && b == 0x80) {
                throw new Asn1Exception("OID 의 아크가 최소 길이로 인코딩되지 않았다.");
            }
            current = current.shiftLeft(7).or(BigInteger.valueOf(b & 0x7F));
            subStart = false;
            if ((b & 0x80) == 0) {
                if (first) {
                    appendFirstTwoArcs(sb, current);
                    first = false;
                } else {
                    sb.append('.').append(current.toString());
                }
                current = BigInteger.ZERO;
                subStart = true;
            }
        }
        if (!subStart) {
            throw new Asn1Exception("OID 의 마지막 아크가 중간에 끝났다.");
        }
        return sb.toString();
    }

    /**
     * 첫 하위 식별자 값에서 앞의 두 아크를 풀어 문자열에 붙인다.
     *
     * @param sb 결과를 붙일 버퍼
     * @param value 첫 하위 식별자 값 ({@code 첫 아크 * 40 + 둘째 아크})
     */
    private static void appendFirstTwoArcs(StringBuilder sb, BigInteger value) {
        BigInteger forty = BigInteger.valueOf(40);
        BigInteger eighty = BigInteger.valueOf(80);
        if (value.compareTo(forty) < 0) {
            sb.append("0.").append(value.toString());
        } else if (value.compareTo(eighty) < 0) {
            sb.append("1.").append(value.subtract(forty).toString());
        } else {
            sb.append("2.").append(value.subtract(eighty).toString());
        }
    }

    /**
     * 아크 문자열 하나를 검사하고 숫자로 바꾼다.
     *
     * @param part 아크 문자열
     * @param whole 오류 메시지에 쓸 전체 OID 문자열
     * @return 아크 값
     * @throws IllegalArgumentException 비어 있거나, 숫자가 아닌 문자가 있거나, 불필요한 앞자리 0 이 있는 경우
     */
    private static BigInteger parseArc(String part, String whole) {
        if (part.length() == 0) {
            throw new IllegalArgumentException("OID 에 빈 아크가 있다 : " + whole);
        }
        for (int i = 0; i < part.length(); i++) {
            char c = part.charAt(i);
            if (c < '0' || c > '9') {
                throw new IllegalArgumentException("OID 아크는 10진수여야 한다 : " + whole);
            }
        }
        if (part.length() > 1 && part.charAt(0) == '0') {
            throw new IllegalArgumentException("OID 아크 앞에 불필요한 0 이 있다 : " + whole);
        }
        return new BigInteger(part);
    }

    /**
     * 음이 아닌 정수를 7비트씩 나누어 하위 식별자 형식(마지막 바이트만 최상위 비트 0)으로 쓴다.
     *
     * @param out 결과를 쓸 스트림
     * @param value 쓸 값 (0 이상)
     */
    private static void writeBase128(ByteArrayOutputStream out, BigInteger value) {
        int groups = Math.max(1, (value.bitLength() + 6) / 7);
        for (int i = groups - 1; i >= 0; i--) {
            int part = value.shiftRight(7 * i).intValue() & 0x7F;
            out.write(i > 0 ? (part | 0x80) : part);
        }
    }
}
