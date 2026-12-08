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

/**
 * {@link DerReader} 가 읽어 낸 DER 요소 하나(태그와 내용)이다.
 * <p>
 * {@code asXxx()} 메소드는 태그가 기대한 타입인지, 내용이 DER 규칙에 맞는지 검사한 뒤 값을 꺼낸다.
 * 어긋나면 {@link Asn1Exception} 을 던진다. 객체는 불변이고, 내용 배열은 읽을 때와 꺼낼 때 모두 복사된다.
 * </p>
 * <p>사용 예 :</p>
 * <pre>
 * DerReader reader = new DerReader(der);
 * DerValue seq = reader.read(Der.TAG_SEQUENCE);
 * DerReader inner = seq.asSequence();
 * String oid = inner.read(Der.TAG_OBJECT_IDENTIFIER).asObjectIdentifier();
 * </pre>
 */
public final class DerValue {

    /**
     * 태그 바이트이다.
     */
    private final int tag;

    /**
     * 내용 바이트이다. 외부로 내보낼 때는 항상 복사한다.
     */
    private final byte[] contents;

    /**
     * 태그와 내용으로 요소를 만든다.
     *
     * @param tag 태그 바이트 (0 ~ 255)
     * @param contents 내용 바이트. 복사해서 보관한다.
     * @throws NullPointerException {@code contents} 가 {@code null} 인 경우
     */
    public DerValue(int tag, byte[] contents) {
        this.tag = tag & 0xFF;
        this.contents = contents.clone();
    }

    /**
     * 태그 바이트를 반환한다.
     *
     * @return 태그 바이트 (0 ~ 255)
     */
    public int getTag() {
        return tag;
    }

    /**
     * 내용 바이트의 복사본을 반환한다.
     *
     * @return 내용 바이트
     */
    public byte[] getContents() {
        return contents.clone();
    }

    /**
     * 태그, 길이, 내용을 합친 완전한 DER 인코딩을 반환한다.
     *
     * @return DER 인코딩
     */
    public byte[] encode() {
        return Der.encode(tag, contents);
    }

    /**
     * 구성형(constructed) 요소의 내용을 읽는 {@link DerReader} 를 반환한다.
     * <p>SEQUENCE 가 아닌 문맥 태그(예 : {@code [0] EXPLICIT}) 안을 읽을 때 쓴다.</p>
     *
     * @return 내용을 읽는 리더
     * @throws Asn1Exception 구성형 요소가 아닌 경우
     */
    public DerReader getReader() throws Asn1Exception {
        if ((tag & 0x20) == 0) {
            throw new Asn1Exception("구성형 요소가 아니다. 태그=0x" + Integer.toHexString(tag));
        }
        return new DerReader(contents);
    }

    /**
     * 이 요소를 SEQUENCE 로 보고 내용을 읽는 {@link DerReader} 를 반환한다.
     *
     * @return 내용을 읽는 리더
     * @throws Asn1Exception 태그가 SEQUENCE 가 아닌 경우
     */
    public DerReader asSequence() throws Asn1Exception {
        expectTag(Der.TAG_SEQUENCE);
        return new DerReader(contents);
    }

    /**
     * 이 요소를 INTEGER 로 보고 값을 꺼낸다.
     *
     * @return 정수 값
     * @throws Asn1Exception 태그가 INTEGER 가 아니거나, 내용이 비었거나, 최소 길이로 인코딩되지 않은 경우
     */
    public BigInteger asInteger() throws Asn1Exception {
        expectTag(Der.TAG_INTEGER);
        if (contents.length == 0) {
            throw new Asn1Exception("INTEGER 의 내용이 비어 있다.");
        }
        if (contents.length > 1) {
            boolean redundantZero = contents[0] == 0 && (contents[1] & 0x80) == 0;
            boolean redundantFf = contents[0] == (byte) 0xFF && (contents[1] & 0x80) != 0;
            if (redundantZero || redundantFf) {
                throw new Asn1Exception("INTEGER 가 최소 길이로 인코딩되지 않았다.");
            }
        }
        return new BigInteger(contents);
    }

    /**
     * 이 요소를 OCTET STRING 으로 보고 바이트를 꺼낸다.
     *
     * @return 바이트의 복사본
     * @throws Asn1Exception 태그가 OCTET STRING 이 아닌 경우
     */
    public byte[] asOctetString() throws Asn1Exception {
        expectTag(Der.TAG_OCTET_STRING);
        return contents.clone();
    }

    /**
     * 이 요소를 BIT STRING 으로 보고 바이트를 꺼낸다. 바이트 단위로 딱 떨어지는 값만 받는다.
     *
     * @return 비트 문자열의 바이트 (사용하지 않는 비트 수를 알리는 첫 바이트는 제외)
     * @throws Asn1Exception 태그가 BIT STRING 이 아니거나, 내용이 비었거나, 사용하지 않는 비트가 0 이 아닌 경우
     */
    public byte[] asBitString() throws Asn1Exception {
        expectTag(Der.TAG_BIT_STRING);
        if (contents.length == 0) {
            throw new Asn1Exception("BIT STRING 의 내용이 비어 있다.");
        }
        if (contents[0] != 0) {
            throw new Asn1Exception("바이트 단위가 아닌 BIT STRING 은 지원하지 않는다.");
        }
        byte[] out = new byte[contents.length - 1];
        System.arraycopy(contents, 1, out, 0, out.length);
        return out;
    }

    /**
     * 이 요소를 OBJECT IDENTIFIER 로 보고 점 표기 문자열로 꺼낸다.
     *
     * @return 점 표기 OID
     * @throws Asn1Exception 태그가 OBJECT IDENTIFIER 가 아니거나 내용이 올바르지 않은 경우
     */
    public String asObjectIdentifier() throws Asn1Exception {
        expectTag(Der.TAG_OBJECT_IDENTIFIER);
        return Oid.decodeContents(contents);
    }

    /**
     * 이 요소가 NULL 인지 확인한다.
     *
     * @throws Asn1Exception 태그가 NULL 이 아니거나 내용이 비어 있지 않은 경우
     */
    public void asNull() throws Asn1Exception {
        expectTag(Der.TAG_NULL);
        if (contents.length != 0) {
            throw new Asn1Exception("NULL 의 내용은 비어 있어야 한다.");
        }
    }

    /**
     * 태그가 기대한 값인지 확인한다.
     *
     * @param expected 기대하는 태그 바이트
     * @throws Asn1Exception 태그가 다른 경우
     */
    public void expectTag(int expected) throws Asn1Exception {
        if (tag != expected) {
            throw new Asn1Exception("태그가 다르다. 기대=0x" + Integer.toHexString(expected) + ", 실제=0x" + Integer.toHexString(tag));
        }
    }
}
