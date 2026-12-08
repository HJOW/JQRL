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

/**
 * X.509 공개키 구조 {@code SubjectPublicKeyInfo} 이다. (RFC 5280)
 * <pre>
 * SubjectPublicKeyInfo ::= SEQUENCE {
 *     algorithm         AlgorithmIdentifier,
 *     subjectPublicKey  BIT STRING }
 * </pre>
 * <p>
 * 자바의 {@code X509EncodedKeySpec} 이 담는 바이트열이 이 구조이다. 객체는 불변이다.
 * </p>
 * <p>사용 예 :</p>
 * <pre>
 * // 만들기
 * AlgorithmIdentifier alg = new AlgorithmIdentifier("2.16.840.1.101.3.4.4.2", null);
 * byte[] x509 = new SubjectPublicKeyInfo(alg, rawPublicKey).encode();
 *
 * // 해석하기
 * SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.parse(x509);
 * String oid = spki.getAlgorithm().getOid();
 * byte[] raw = spki.getPublicKey();
 * </pre>
 */
public final class SubjectPublicKeyInfo {

    /**
     * 공개키 알고리즘 식별자이다.
     */
    private final AlgorithmIdentifier algorithm;

    /**
     * 알고리즘별 공개키 바이트이다. 외부로 내보낼 때는 항상 복사한다.
     */
    private final byte[] publicKey;

    /**
     * 공개키 구조를 만든다.
     *
     * @param algorithm 알고리즘 식별자
     * @param publicKey 알고리즘별 공개키 바이트. 복사해서 보관한다.
     * @throws NullPointerException 인자가 {@code null} 인 경우
     */
    public SubjectPublicKeyInfo(AlgorithmIdentifier algorithm, byte[] publicKey) {
        if (algorithm == null) {
            throw new NullPointerException("algorithm");
        }
        this.algorithm = algorithm;
        this.publicKey = publicKey.clone();
    }

    /**
     * 알고리즘 식별자를 반환한다.
     *
     * @return 알고리즘 식별자
     */
    public AlgorithmIdentifier getAlgorithm() {
        return algorithm;
    }

    /**
     * 알고리즘별 공개키 바이트의 복사본을 반환한다.
     *
     * @return 공개키 바이트
     */
    public byte[] getPublicKey() {
        return publicKey.clone();
    }

    /**
     * X.509 DER 인코딩을 만든다.
     *
     * @return {@code SubjectPublicKeyInfo} 의 DER 인코딩
     */
    public byte[] encode() {
        return Der.sequence(algorithm.encode(), Der.bitString(publicKey));
    }

    /**
     * X.509 DER 인코딩을 해석한다.
     *
     * @param der {@code SubjectPublicKeyInfo} 하나만 담긴 DER 데이터
     * @return 해석한 객체
     * @throws NullPointerException {@code der} 가 {@code null} 인 경우
     * @throws Asn1Exception 구조가 올바르지 않거나 뒤에 남는 데이터가 있는 경우
     */
    public static SubjectPublicKeyInfo parse(byte[] der) throws Asn1Exception {
        DerReader top = new DerReader(der);
        DerValue seq = top.read(Der.TAG_SEQUENCE);
        top.requireEnd();
        DerReader inner = seq.asSequence();
        AlgorithmIdentifier alg = AlgorithmIdentifier.parse(inner.read(Der.TAG_SEQUENCE));
        byte[] key = inner.read(Der.TAG_BIT_STRING).asBitString();
        inner.requireEnd();
        return new SubjectPublicKeyInfo(alg, key);
    }
}
