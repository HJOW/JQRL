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

import java.util.Arrays;

/**
 * X.509 의 {@code AlgorithmIdentifier} 구조({@code SEQUENCE { OBJECT IDENTIFIER, 파라미터(선택) }})이다.
 * <p>
 * 공개키(SubjectPublicKeyInfo)와 개인키(PKCS#8 PrivateKeyInfo)가 공통으로 쓴다.
 * ML-KEM, ML-DSA, SLH-DSA 는 파라미터를 두지 않는다. (파라미터 부분이 아예 없다.)
 * RSA 는 파라미터로 NULL 을 둔다. 이 클래스는 파라미터를 해석하지 않고 DER 인코딩된 요소 그대로 보관한다.
 * 객체는 불변이다.
 * </p>
 * <p>사용 예 :</p>
 * <pre>
 * AlgorithmIdentifier alg = new AlgorithmIdentifier("2.16.840.1.101.3.4.4.2", null);   // ML-KEM-768, 파라미터 없음
 * byte[] der = alg.encode();
 * AlgorithmIdentifier same = AlgorithmIdentifier.parse(der);
 * </pre>
 */
public final class AlgorithmIdentifier {

    /**
     * 알고리즘의 점 표기 OID 이다.
     */
    private final String oid;

    /**
     * DER 로 인코딩된 파라미터 요소이다. 파라미터가 없으면 {@code null} 이다.
     */
    private final byte[] parameters;

    /**
     * 알고리즘 식별자를 만든다.
     *
     * @param oid 점 표기 OID. 형식이 올바른지 검사한다.
     * @param parameters DER 로 인코딩된 파라미터 요소 하나. 파라미터가 없으면 {@code null}. 복사해서 보관한다.
     * @throws NullPointerException {@code oid} 가 {@code null} 인 경우
     * @throws IllegalArgumentException OID 형식이 올바르지 않은 경우
     */
    public AlgorithmIdentifier(String oid, byte[] parameters) {
        Oid.encodeContents(oid);
        this.oid = oid;
        this.parameters = parameters == null ? null : parameters.clone();
    }

    /**
     * 알고리즘의 OID 를 반환한다.
     *
     * @return 점 표기 OID
     */
    public String getOid() {
        return oid;
    }

    /**
     * DER 로 인코딩된 파라미터 요소의 복사본을 반환한다.
     *
     * @return 파라미터 요소. 파라미터가 없으면 {@code null}
     */
    public byte[] getParameters() {
        return parameters == null ? null : parameters.clone();
    }

    /**
     * {@code SEQUENCE { OID, 파라미터(선택) }} 의 DER 인코딩을 만든다.
     *
     * @return DER 인코딩
     */
    public byte[] encode() {
        byte[] oidElement = Der.objectIdentifier(oid);
        if (parameters == null) {
            return Der.sequence(oidElement);
        }
        return Der.sequence(oidElement, parameters);
    }

    /**
     * DER 로 인코딩된 알고리즘 식별자를 해석한다.
     *
     * @param der {@code AlgorithmIdentifier} 하나만 담긴 DER 데이터
     * @return 해석한 객체
     * @throws NullPointerException {@code der} 가 {@code null} 인 경우
     * @throws Asn1Exception 구조가 올바르지 않거나 뒤에 남는 데이터가 있는 경우
     */
    public static AlgorithmIdentifier parse(byte[] der) throws Asn1Exception {
        DerReader reader = new DerReader(der);
        DerValue value = reader.read(Der.TAG_SEQUENCE);
        reader.requireEnd();
        return parse(value);
    }

    /**
     * 이미 읽어 둔 SEQUENCE 요소를 알고리즘 식별자로 해석한다.
     * <p>SPKI, PKCS#8 처럼 알고리즘 식별자가 더 큰 구조 안에 들어 있을 때 쓴다.</p>
     *
     * @param sequence {@code AlgorithmIdentifier} 를 나타내는 SEQUENCE 요소
     * @return 해석한 객체
     * @throws NullPointerException {@code sequence} 가 {@code null} 인 경우
     * @throws Asn1Exception 구조가 올바르지 않은 경우 (OID 가 없거나, 파라미터가 둘 이상인 경우 등)
     */
    public static AlgorithmIdentifier parse(DerValue sequence) throws Asn1Exception {
        DerReader inner = sequence.asSequence();
        String oid = inner.read(Der.TAG_OBJECT_IDENTIFIER).asObjectIdentifier();
        byte[] params = null;
        if (inner.hasMore()) {
            params = inner.read().encode();
        }
        inner.requireEnd();
        return new AlgorithmIdentifier(oid, params);
    }

    /**
     * 다른 객체와 같은지 비교한다. OID 와 파라미터가 모두 같으면 같은 것으로 본다.
     *
     * @param o 비교할 객체
     * @return 같으면 {@code true}
     */
    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof AlgorithmIdentifier)) {
            return false;
        }
        AlgorithmIdentifier other = (AlgorithmIdentifier) o;
        return oid.equals(other.oid) && Arrays.equals(parameters, other.parameters);
    }

    /**
     * {@link #equals(Object)} 와 일관된 해시 값을 반환한다.
     *
     * @return 해시 값
     */
    @Override
    public int hashCode() {
        return 31 * oid.hashCode() + Arrays.hashCode(parameters);
    }

    /**
     * 사람이 읽을 수 있는 설명을 반환한다. OID 와 파라미터 유무만 담는다.
     *
     * @return 설명 문자열
     */
    @Override
    public String toString() {
        return "AlgorithmIdentifier[oid=" + oid + ", parameters=" + (parameters == null ? "없음" : "있음") + "]";
    }
}
