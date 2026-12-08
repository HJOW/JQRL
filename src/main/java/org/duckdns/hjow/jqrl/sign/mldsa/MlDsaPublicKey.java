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
package org.duckdns.hjow.jqrl.sign.mldsa;

import java.security.spec.InvalidKeySpecException;

import org.duckdns.hjow.jqrl.asn1.AlgorithmIdentifier;
import org.duckdns.hjow.jqrl.asn1.Asn1Exception;
import org.duckdns.hjow.jqrl.asn1.SubjectPublicKeyInfo;
import org.duckdns.hjow.jqrl.key.JqrlPublicKey;

/**
 * ML-DSA 공개키이다. 인코딩은 X.509 {@code SubjectPublicKeyInfo} 이다. (IETF LAMPS 규격: 알고리즘 식별자에는 파라미터가 없고,
 * {@code subjectPublicKey} 비트 문자열이 FIPS 204 의 공개키 {@code pk} 이다.) JDK 24 이상의 ML-DSA 공개키와 서로 호환된다.
 * <pre>
 * MlDsaPublicKey pub = MlDsaPublicKey.decode(x509Bytes);
 * MlDsaParameterSet set = pub.getParameterSet();
 * </pre>
 */
public final class MlDsaPublicKey extends JqrlPublicKey {

    /**
     * 직렬화 버전 번호이다.
     */
    private static final long serialVersionUID = 1L;

    /**
     * 파라미터 셋이다.
     */
    private final MlDsaParameterSet parameterSet;

    /**
     * 원시 공개키(pk)이다.
     */
    private final byte[] rawKey;

    /**
     * 원시 공개키로 키 객체를 만든다.
     *
     * @param parameterSet 파라미터 셋
     * @param rawKey 원시 공개키 (pk). 복사해서 보관한다.
     * @throws IllegalArgumentException 공개키 길이가 올바르지 않은 경우
     */
    public MlDsaPublicKey(MlDsaParameterSet parameterSet, byte[] rawKey) {
        super(parameterSet.getName(), "X.509", encodeSpki(parameterSet, rawKey));
        this.parameterSet = parameterSet;
        this.rawKey = rawKey.clone();
    }

    /**
     * X.509 인코딩에서 공개키를 복원한다.
     *
     * @param x509 {@code SubjectPublicKeyInfo} DER 바이트
     * @return 공개키
     * @throws InvalidKeySpecException 형식이 올바르지 않거나 ML-DSA 가 아닌 경우
     */
    public static MlDsaPublicKey decode(byte[] x509) throws InvalidKeySpecException {
        SubjectPublicKeyInfo info;
        try {
            info = SubjectPublicKeyInfo.parse(x509);
        } catch (Asn1Exception e) {
            InvalidKeySpecException wrapped = new InvalidKeySpecException("공개키 인코딩을 해석할 수 없다.");
            wrapped.initCause(e);
            throw wrapped;
        }
        MlDsaParameterSet set = MlDsaParameterSet.find(info.getAlgorithm().getOid());
        if (set == null) {
            throw new InvalidKeySpecException("ML-DSA 공개키가 아니다 : OID " + info.getAlgorithm().getOid());
        }
        if (info.getAlgorithm().getParameters() != null) {
            throw new InvalidKeySpecException("ML-DSA 알고리즘 식별자에는 파라미터가 없어야 한다.");
        }
        byte[] raw = info.getPublicKey();
        if (raw.length != set.getPublicKeyLength()) {
            throw new InvalidKeySpecException("올바르지 않은 " + set.getName() + " 공개키 길이이다 : " + raw.length);
        }
        return new MlDsaPublicKey(set, raw);
    }

    /**
     * 파라미터 셋을 알려 준다.
     *
     * @return 파라미터 셋
     */
    public MlDsaParameterSet getParameterSet() {
        return parameterSet;
    }

    /**
     * 원시 공개키(pk)를 알려 준다.
     *
     * @return 공개키의 복사본
     */
    public byte[] getRawKey() {
        return rawKey.clone();
    }

    /**
     * X.509 인코딩을 만든다.
     *
     * @param set 파라미터 셋
     * @param raw 원시 공개키
     * @return {@code SubjectPublicKeyInfo} DER 바이트
     * @throws IllegalArgumentException 길이가 올바르지 않은 경우
     */
    private static byte[] encodeSpki(MlDsaParameterSet set, byte[] raw) {
        if (raw == null || raw.length != set.getPublicKeyLength()) {
            throw new IllegalArgumentException("공개키 길이가 올바르지 않다. " + set.getName() + " 은 " + set.getPublicKeyLength()
                    + "바이트이다.");
        }
        return new SubjectPublicKeyInfo(new AlgorithmIdentifier(set.getOid(), null), raw).encode();
    }
}
