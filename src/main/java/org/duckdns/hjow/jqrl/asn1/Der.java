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

import java.math.BigInteger;

import org.duckdns.hjow.jqrl.util.Bytes;

/**
 * ASN.1 DER 요소(태그, 길이, 내용)를 만드는 정적 유틸리티이다.
 * <p>
 * 각 메소드는 태그와 길이까지 붙은 완성된 요소를 {@code byte[]} 로 반환한다.
 * 반환된 요소를 {@link #sequence(byte[][])} 등에 다시 넣어 중첩 구조를 만든다.
 * 태그 번호가 30 을 넘는 상위 태그(high tag number)는 지원하지 않는다.
 * </p>
 * <p>사용 예 : 알고리즘 식별자 {@code SEQUENCE { OID, NULL }} 만들기</p>
 * <pre>
 * byte[] algId = Der.sequence(
 *         Der.objectIdentifier("1.2.840.113549.1.1.1"),
 *         Der.nullValue());
 * </pre>
 */
public final class Der {

    /** INTEGER 의 태그이다. */
    public static final int TAG_INTEGER = 0x02;

    /** BIT STRING 의 태그이다. */
    public static final int TAG_BIT_STRING = 0x03;

    /** OCTET STRING 의 태그이다. */
    public static final int TAG_OCTET_STRING = 0x04;

    /** NULL 의 태그이다. */
    public static final int TAG_NULL = 0x05;

    /** OBJECT IDENTIFIER 의 태그이다. */
    public static final int TAG_OBJECT_IDENTIFIER = 0x06;

    /** SEQUENCE 의 태그이다. (구성형 비트 포함) */
    public static final int TAG_SEQUENCE = 0x30;

    /**
     * 인스턴스 생성을 막기 위한 생성자이다. 모든 기능은 정적 메소드로 사용한다.
     */
    private Der() {
    }

    /**
     * 태그와 내용으로 DER 요소를 만든다. 길이는 최소 바이트 수로 자동 계산된다.
     *
     * @param tag 태그 바이트 (0 ~ 255). 하위 5비트가 모두 1 인 상위 태그 형식은 쓸 수 없다.
     * @param contents 내용 바이트
     * @return {@code 태그 || 길이 || 내용} 으로 이루어진 새 배열
     * @throws NullPointerException {@code contents} 가 {@code null} 인 경우
     * @throws IllegalArgumentException 태그가 범위를 벗어났거나 상위 태그 형식인 경우
     */
    public static byte[] encode(int tag, byte[] contents) {
        if (tag < 0 || tag > 0xFF || (tag & 0x1F) == 0x1F) {
            throw new IllegalArgumentException("지원하지 않는 태그이다 : " + tag);
        }
        byte[] length = encodeLength(contents.length);
        byte[] out = new byte[1 + length.length + contents.length];
        out[0] = (byte) tag;
        System.arraycopy(length, 0, out, 1, length.length);
        System.arraycopy(contents, 0, out, 1 + length.length, contents.length);
        return out;
    }

    /**
     * DER 길이 필드를 만든다.
     * <p>127 이하는 1바이트, 그보다 크면 {@code 0x80 | 길이 바이트 수} 뒤에 빅 엔디언 길이를 최소 바이트로 쓴다.</p>
     *
     * @param length 내용의 길이 (0 이상)
     * @return 길이 필드 바이트
     * @throws IllegalArgumentException {@code length} 가 음수인 경우
     */
    public static byte[] encodeLength(int length) {
        if (length < 0) {
            throw new IllegalArgumentException("길이는 음수일 수 없다 : " + length);
        }
        if (length < 0x80) {
            return new byte[] {(byte) length};
        }
        int n;
        if (length <= 0xFF) {
            n = 1;
        } else if (length <= 0xFFFF) {
            n = 2;
        } else if (length <= 0xFFFFFF) {
            n = 3;
        } else {
            n = 4;
        }
        byte[] out = new byte[1 + n];
        out[0] = (byte) (0x80 | n);
        for (int i = 0; i < n; i++) {
            out[1 + i] = (byte) (length >>> (8 * (n - 1 - i)));
        }
        return out;
    }

    /**
     * 여러 요소를 하나로 묶은 SEQUENCE 를 만든다.
     *
     * @param elements 이미 DER 로 인코딩된 요소들. 순서대로 이어 붙인다.
     * @return SEQUENCE 요소
     * @throws NullPointerException 인자 또는 그 요소가 {@code null} 인 경우
     */
    public static byte[] sequence(byte[]... elements) {
        return encode(TAG_SEQUENCE, Bytes.concat(elements));
    }

    /**
     * INTEGER 요소를 만든다. 내용은 2의 보수 방식의 최소 길이 바이트이다.
     *
     * @param value 정수 값 (음수 가능)
     * @return INTEGER 요소
     * @throws NullPointerException {@code value} 가 {@code null} 인 경우
     */
    public static byte[] integer(BigInteger value) {
        return encode(TAG_INTEGER, value.toByteArray());
    }

    /**
     * int 값으로 INTEGER 요소를 만든다.
     *
     * @param value 정수 값 (음수 가능)
     * @return INTEGER 요소
     */
    public static byte[] integer(int value) {
        return integer(BigInteger.valueOf(value));
    }

    /**
     * OCTET STRING 요소를 만든다.
     *
     * @param data 담을 바이트
     * @return OCTET STRING 요소
     * @throws NullPointerException {@code data} 가 {@code null} 인 경우
     */
    public static byte[] octetString(byte[] data) {
        return encode(TAG_OCTET_STRING, data);
    }

    /**
     * BIT STRING 요소를 만든다. 바이트 단위로 딱 떨어지는 값만 다루므로 사용하지 않는 비트 수는 항상 0 이다.
     *
     * @param data 담을 바이트
     * @return BIT STRING 요소 (내용의 첫 바이트는 0)
     * @throws NullPointerException {@code data} 가 {@code null} 인 경우
     */
    public static byte[] bitString(byte[] data) {
        return encode(TAG_BIT_STRING, Bytes.concat(new byte[] {0}, data));
    }

    /**
     * NULL 요소({@code 05 00})를 만든다.
     *
     * @return NULL 요소
     */
    public static byte[] nullValue() {
        return encode(TAG_NULL, Bytes.EMPTY);
    }

    /**
     * OBJECT IDENTIFIER 요소를 만든다.
     *
     * @param oid 점 표기 OID (예 : {@code "2.16.840.1.101.3.4.4.2"})
     * @return OBJECT IDENTIFIER 요소
     * @throws NullPointerException {@code oid} 가 {@code null} 인 경우
     * @throws IllegalArgumentException OID 형식이 올바르지 않은 경우
     */
    public static byte[] objectIdentifier(String oid) {
        return encode(TAG_OBJECT_IDENTIFIER, Oid.encodeContents(oid));
    }

    /**
     * 문맥 특정(context-specific) 태그 요소를 만든다. {@code [0]}, {@code [1]} 같은 태그에 쓴다.
     *
     * @param tagNumber 태그 번호 (0 ~ 30)
     * @param constructed 내용이 DER 요소들로 이루어진 구성형이면 {@code true}, 값 자체이면 {@code false}
     * @param contents 내용 바이트
     * @return 문맥 태그 요소
     * @throws NullPointerException {@code contents} 가 {@code null} 인 경우
     * @throws IllegalArgumentException 태그 번호가 0 ~ 30 범위를 벗어난 경우
     */
    public static byte[] contextSpecific(int tagNumber, boolean constructed, byte[] contents) {
        if (tagNumber < 0 || tagNumber > 30) {
            throw new IllegalArgumentException("태그 번호는 0 ~ 30 이어야 한다 : " + tagNumber);
        }
        return encode(0x80 | (constructed ? 0x20 : 0) | tagNumber, contents);
    }
}
