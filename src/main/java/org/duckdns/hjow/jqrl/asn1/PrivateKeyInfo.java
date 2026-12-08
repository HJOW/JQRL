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
 * PKCS#8 개인키 구조 {@code PrivateKeyInfo} 이다. (RFC 5958 / RFC 5208)
 * <pre>
 * PrivateKeyInfo ::= SEQUENCE {
 *     version              INTEGER (0),
 *     privateKeyAlgorithm  AlgorithmIdentifier,
 *     privateKey           OCTET STRING,
 *     attributes           [0] IMPLICIT Attributes OPTIONAL }
 * </pre>
 * <p>
 * 자바의 {@code PKCS8EncodedKeySpec} 이 담는 바이트열이 이 구조이다.
 * 만들 때는 항상 version 0 이고 attributes 는 넣지 않는다.
 * 해석할 때는 version 0 과 1(RFC 5958 의 OneAsymmetricKey)을 받으며, 뒤따르는 선택 요소
 * ({@code [0]} attributes, {@code [1]} publicKey)는 읽고 버린다.
 * </p>
 * <p>
 * <b>주의</b> : 이 객체는 개인키 바이트를 담는다. 사용이 끝나면 {@link #getPrivateKey()} 로 받은 배열과
 * {@link #encode()} 결과를 {@link org.duckdns.hjow.jqrl.util.Zeroizer#wipe(byte[])} 로 지운다.
 * {@link #toString()} 은 개인키 내용을 출력하지 않는다.
 * </p>
 * <p>사용 예 :</p>
 * <pre>
 * byte[] pkcs8 = new PrivateKeyInfo(alg, rawPrivateKey).encode();
 * PrivateKeyInfo info = PrivateKeyInfo.parse(pkcs8);
 * byte[] raw = info.getPrivateKey();
 * </pre>
 */
public final class PrivateKeyInfo {

    /**
     * 알고리즘 식별자이다.
     */
    private final AlgorithmIdentifier algorithm;

    /**
     * 알고리즘별 개인키 바이트이다. 외부로 내보낼 때는 항상 복사한다.
     */
    private final byte[] privateKey;

    /**
     * 개인키 구조를 만든다.
     *
     * @param algorithm 알고리즘 식별자
     * @param privateKey 알고리즘별 개인키 바이트. 복사해서 보관한다.
     * @throws NullPointerException 인자가 {@code null} 인 경우
     */
    public PrivateKeyInfo(AlgorithmIdentifier algorithm, byte[] privateKey) {
        if (algorithm == null) {
            throw new NullPointerException("algorithm");
        }
        this.algorithm = algorithm;
        this.privateKey = privateKey.clone();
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
     * 알고리즘별 개인키 바이트의 복사본을 반환한다. 사용이 끝나면 호출한 쪽에서 지운다.
     *
     * @return 개인키 바이트
     */
    public byte[] getPrivateKey() {
        return privateKey.clone();
    }

    /**
     * PKCS#8 DER 인코딩을 만든다. version 은 0 이고 attributes 는 넣지 않는다.
     *
     * @return {@code PrivateKeyInfo} 의 DER 인코딩. 개인키가 들어 있으므로 사용 후 지운다.
     */
    public byte[] encode() {
        return Der.sequence(Der.integer(0), algorithm.encode(), Der.octetString(privateKey));
    }

    /**
     * PKCS#8 DER 인코딩을 해석한다.
     *
     * @param der {@code PrivateKeyInfo} 하나만 담긴 DER 데이터
     * @return 해석한 객체
     * @throws NullPointerException {@code der} 가 {@code null} 인 경우
     * @throws Asn1Exception 구조가 올바르지 않거나, version 이 0 이나 1 이 아니거나, 뒤에 남는 데이터가 있는 경우
     */
    public static PrivateKeyInfo parse(byte[] der) throws Asn1Exception {
        DerReader top = new DerReader(der);
        DerValue seq = top.read(Der.TAG_SEQUENCE);
        top.requireEnd();
        DerReader inner = seq.asSequence();
        BigInteger version = inner.read(Der.TAG_INTEGER).asInteger();
        if (!version.equals(BigInteger.ZERO) && !version.equals(BigInteger.ONE)) {
            throw new Asn1Exception("지원하지 않는 PKCS#8 version 이다.");
        }
        AlgorithmIdentifier alg = AlgorithmIdentifier.parse(inner.read(Der.TAG_SEQUENCE));
        byte[] key = inner.read(Der.TAG_OCTET_STRING).asOctetString();
        while (inner.hasMore()) {
            int tag = inner.peekTag();
            if (tag != 0xA0 && tag != 0x81) {
                throw new Asn1Exception("PKCS#8 구조에 알 수 없는 요소가 있다. 태그=0x" + Integer.toHexString(tag));
            }
            inner.read();
        }
        return new PrivateKeyInfo(alg, key);
    }

    /**
     * 사람이 읽을 수 있는 설명을 반환한다. 알고리즘과 개인키 길이만 담고 개인키 내용은 담지 않는다.
     *
     * @return 설명 문자열
     */
    @Override
    public String toString() {
        return "PrivateKeyInfo[algorithm=" + algorithm + ", privateKeyLength=" + privateKey.length + "]";
    }
}
