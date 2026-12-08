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

import org.duckdns.hjow.jqrl.util.Bytes;

/**
 * DER 로 인코딩된 바이트열에서 요소를 차례로 읽는 리더이다.
 * <p>
 * DER 규칙을 엄격히 확인한다. 정해지지 않은 길이(indefinite length), 최소 길이가 아닌 길이 표기,
 * 데이터 범위를 넘는 길이, 상위 태그 형식은 모두 {@link Asn1Exception} 으로 거부한다.
 * 이 클래스의 인스턴스는 읽은 위치를 기억하므로 여러 스레드가 함께 쓰면 안 된다.
 * </p>
 * <p>사용 예 : {@code SEQUENCE { INTEGER, OCTET STRING }} 읽기</p>
 * <pre>
 * DerReader top = new DerReader(der);
 * DerReader seq = top.read(Der.TAG_SEQUENCE).asSequence();
 * top.requireEnd();                                      // 뒤에 남는 데이터가 없어야 한다
 * BigInteger n = seq.read(Der.TAG_INTEGER).asInteger();
 * byte[] data  = seq.read(Der.TAG_OCTET_STRING).asOctetString();
 * seq.requireEnd();
 * </pre>
 */
public final class DerReader {

    /**
     * 읽을 데이터이다. 읽기 전용으로만 쓰며 복사하지 않는다.
     */
    private final byte[] data;

    /**
     * 다음에 읽을 위치이다.
     */
    private int pos;

    /**
     * 읽기 범위의 끝 위치(포함하지 않음)이다.
     */
    private final int end;

    /**
     * 배열 전체를 읽는 리더를 만든다.
     *
     * @param data DER 데이터. 읽는 동안 내용을 바꾸면 안 된다.
     * @throws NullPointerException {@code data} 가 {@code null} 인 경우
     */
    public DerReader(byte[] data) {
        this(data, 0, data.length);
    }

    /**
     * 배열의 한 구간을 읽는 리더를 만든다.
     *
     * @param data DER 데이터. 읽는 동안 내용을 바꾸면 안 된다.
     * @param offset 읽기 시작 위치
     * @param length 읽을 바이트 수
     * @throws NullPointerException {@code data} 가 {@code null} 인 경우
     * @throws IndexOutOfBoundsException 구간이 배열 범위를 벗어난 경우
     */
    public DerReader(byte[] data, int offset, int length) {
        Bytes.checkRange(data.length, offset, length);
        this.data = data;
        this.pos = offset;
        this.end = offset + length;
    }

    /**
     * 읽을 데이터가 남아 있는지 확인한다.
     *
     * @return 남은 데이터가 있으면 {@code true}
     */
    public boolean hasMore() {
        return pos < end;
    }

    /**
     * 다음 요소의 태그를 읽지 않고 미리 본다. 선택 요소(OPTIONAL)가 있는지 확인할 때 쓴다.
     *
     * @return 다음 요소의 태그 바이트 (0 ~ 255)
     * @throws Asn1Exception 남은 데이터가 없는 경우
     */
    public int peekTag() throws Asn1Exception {
        if (pos >= end) {
            throw new Asn1Exception("읽을 데이터가 남아 있지 않다.");
        }
        return data[pos] & 0xFF;
    }

    /**
     * 다음 요소 하나를 읽는다.
     *
     * @return 읽은 요소
     * @throws Asn1Exception 데이터가 부족하거나 DER 규칙에 어긋나는 경우
     */
    public DerValue read() throws Asn1Exception {
        if (pos >= end) {
            throw new Asn1Exception("읽을 데이터가 남아 있지 않다.");
        }
        int tag = data[pos++] & 0xFF;
        if ((tag & 0x1F) == 0x1F) {
            throw new Asn1Exception("상위 태그 형식은 지원하지 않는다.");
        }
        if (pos >= end) {
            throw new Asn1Exception("길이 필드가 없다.");
        }
        int first = data[pos++] & 0xFF;
        int length;
        if (first < 0x80) {
            length = first;
        } else if (first == 0x80) {
            throw new Asn1Exception("정해지지 않은 길이(indefinite length)는 DER 에서 허용되지 않는다.");
        } else {
            int n = first & 0x7F;
            if (n > 4) {
                throw new Asn1Exception("길이 필드가 너무 길다.");
            }
            if (end - pos < n) {
                throw new Asn1Exception("길이 필드가 데이터 범위를 넘는다.");
            }
            if (data[pos] == 0) {
                throw new Asn1Exception("길이가 최소 바이트로 인코딩되지 않았다.");
            }
            length = 0;
            for (int i = 0; i < n; i++) {
                length = (length << 8) | (data[pos++] & 0xFF);
            }
            if (length < 0) {
                throw new Asn1Exception("길이가 너무 크다.");
            }
            if (length < 0x80) {
                throw new Asn1Exception("짧은 길이를 긴 형식으로 인코딩할 수 없다.");
            }
        }
        if (length > end - pos) {
            throw new Asn1Exception("내용 길이가 데이터 범위를 넘는다.");
        }
        DerValue value = new DerValue(tag, Bytes.slice(data, pos, length));
        pos += length;
        return value;
    }

    /**
     * 다음 요소 하나를 읽되, 태그가 기대한 값인지 확인한다.
     *
     * @param expectedTag 기대하는 태그 바이트
     * @return 읽은 요소
     * @throws Asn1Exception 데이터가 부족하거나, DER 규칙에 어긋나거나, 태그가 다른 경우
     */
    public DerValue read(int expectedTag) throws Asn1Exception {
        DerValue value = read();
        value.expectTag(expectedTag);
        return value;
    }

    /**
     * 읽을 데이터가 더 남아 있지 않은지 확인한다. 구조를 모두 읽은 뒤 뒤에 쓰레기 데이터가 붙어 있는지 검사할 때 쓴다.
     *
     * @throws Asn1Exception 남은 데이터가 있는 경우
     */
    public void requireEnd() throws Asn1Exception {
        if (pos != end) {
            throw new Asn1Exception("예상하지 못한 데이터가 뒤에 남아 있다 : " + (end - pos) + " 바이트");
        }
    }
}
