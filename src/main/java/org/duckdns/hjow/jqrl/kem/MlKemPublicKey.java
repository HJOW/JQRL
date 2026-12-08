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
package org.duckdns.hjow.jqrl.kem;

import java.security.spec.InvalidKeySpecException;

import org.duckdns.hjow.jqrl.asn1.AlgorithmIdentifier;
import org.duckdns.hjow.jqrl.asn1.Asn1Exception;
import org.duckdns.hjow.jqrl.asn1.SubjectPublicKeyInfo;
import org.duckdns.hjow.jqrl.key.JqrlPublicKey;

/**
 * ML-KEM 공개키(캡슐화 키)이다. 인코딩은 X.509 {@code SubjectPublicKeyInfo} 이다. (IETF LAMPS 규격: 알고리즘 식별자에는
 * 파라미터가 없고, {@code subjectPublicKey} 비트 문자열이 원시 캡슐화 키이다.)
 * <p>
 * 이 인코딩은 JDK 24 이상의 {@code ML-KEM} 공개키와 서로 호환된다.
 * </p>
 * <pre>
 * MlKemPublicKey pub = MlKemPublicKey.decode(x509Bytes);            // X.509 바이트에서 복원
 * MlKemParameterSet set = pub.getParameterSet();
 * byte[] raw = pub.getRawKey();                                      // 원시 캡슐화 키 (ek)
 * </pre>
 */
public final class MlKemPublicKey extends JqrlPublicKey {

    /**
     * 직렬화 버전 번호이다.
     */
    private static final long serialVersionUID = 1L;

    /**
     * 파라미터 셋이다.
     */
    private final MlKemParameterSet parameterSet;

    /**
     * 원시 캡슐화 키이다.
     */
    private final byte[] rawKey;

    /**
     * 원시 캡슐화 키로 공개키를 만든다. 길이와 모듈러 검사를 한다.
     *
     * @param parameterSet 파라미터 셋
     * @param rawKey 원시 캡슐화 키 (ek). 복사해서 보관한다.
     * @throws IllegalArgumentException 캡슐화 키가 올바르지 않은 경우
     */
    public MlKemPublicKey(MlKemParameterSet parameterSet, byte[] rawKey) {
        super(parameterSet.getName(), "X.509", encodeSpki(parameterSet, rawKey));
        this.parameterSet = parameterSet;
        this.rawKey = rawKey.clone();
    }

    /**
     * X.509 인코딩에서 공개키를 복원한다.
     *
     * @param x509 {@code SubjectPublicKeyInfo} DER 바이트
     * @return 공개키
     * @throws InvalidKeySpecException 형식이 올바르지 않거나, ML-KEM 이 아니거나, 키 내용이 올바르지 않은 경우
     */
    public static MlKemPublicKey decode(byte[] x509) throws InvalidKeySpecException {
        SubjectPublicKeyInfo info;
        try {
            info = SubjectPublicKeyInfo.parse(x509);
        } catch (Asn1Exception e) {
            InvalidKeySpecException wrapped = new InvalidKeySpecException("공개키 인코딩을 해석할 수 없다.");
            wrapped.initCause(e);
            throw wrapped;
        }
        MlKemParameterSet set = MlKemParameterSet.find(info.getAlgorithm().getOid());
        if (set == null) {
            throw new InvalidKeySpecException("ML-KEM 공개키가 아니다 : OID " + info.getAlgorithm().getOid());
        }
        if (info.getAlgorithm().getParameters() != null) {
            throw new InvalidKeySpecException("ML-KEM 알고리즘 식별자에는 파라미터가 없어야 한다.");
        }
        byte[] raw = info.getPublicKey();
        if (!MlKem.isValidEncapsulationKey(set, raw)) {
            throw new InvalidKeySpecException("올바르지 않은 " + set.getName() + " 캡슐화 키이다. (길이 또는 모듈러 검사 실패)");
        }
        return new MlKemPublicKey(set, raw);
    }

    /**
     * 파라미터 셋을 알려 준다.
     *
     * @return 파라미터 셋
     */
    public MlKemParameterSet getParameterSet() {
        return parameterSet;
    }

    /**
     * 원시 캡슐화 키(ek)를 알려 준다.
     *
     * @return 캡슐화 키의 복사본
     */
    public byte[] getRawKey() {
        return rawKey.clone();
    }

    /**
     * X.509 인코딩을 만든다.
     *
     * @param set 파라미터 셋
     * @param raw 원시 캡슐화 키
     * @return {@code SubjectPublicKeyInfo} DER 바이트
     * @throws IllegalArgumentException 캡슐화 키가 올바르지 않은 경우
     */
    private static byte[] encodeSpki(MlKemParameterSet set, byte[] raw) {
        MlKem.checkEncapsulationKey(set, raw);
        return new SubjectPublicKeyInfo(new AlgorithmIdentifier(set.getOid(), null), raw).encode();
    }
}
