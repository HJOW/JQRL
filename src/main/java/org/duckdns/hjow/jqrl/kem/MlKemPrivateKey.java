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
import org.duckdns.hjow.jqrl.asn1.Der;
import org.duckdns.hjow.jqrl.asn1.DerReader;
import org.duckdns.hjow.jqrl.asn1.DerValue;
import org.duckdns.hjow.jqrl.asn1.PrivateKeyInfo;
import org.duckdns.hjow.jqrl.key.JqrlPrivateKey;
import org.duckdns.hjow.jqrl.util.ConstantTime;
import org.duckdns.hjow.jqrl.util.Zeroizer;

/**
 * ML-KEM 개인키(역캡슐화 키)이다. 인코딩({@link #getEncoded()})은 PKCS#8 {@code PrivateKeyInfo} 이다.
 * <p>
 * IETF LAMPS 규격은 개인키 형식 세 가지를 정의한다. 이 클래스는 세 가지를 모두 읽는다.
 * </p>
 * <ul>
 * <li>expandedKey : {@code OCTET STRING} - FIPS 203 의 확장 역캡슐화 키 {@code dk}. <b>{@link #getEncoded()} 의 기본 형식</b>이다.
 *     JDK 24 이상의 ML-KEM 이 만들고 읽는 형식이라 가장 널리 호환된다.</li>
 * <li>seed : {@code [0] IMPLICIT OCTET STRING (64바이트)} - 시드({@code d || z}). 크기가 가장 작다. {@link #encodeSeedForm()} 으로 얻는다.
 *     (JDK 25 는 이 형식을 읽지 못한다.)</li>
 * <li>both : {@code SEQUENCE { seed, expandedKey }} - {@link #encodeBothForm()} 으로 얻는다. 읽을 때 둘이 서로 맞는지 확인한다.</li>
 * </ul>
 * <p>
 * 시드는 이 라이브러리가 만든 키이거나 seed / both 형식에서 읽은 키에서만 알 수 있다. 시드를 모르는 키는 {@link #getSeed()} 가 {@code null} 이다.
 * 이 객체는 {@link #destroy()} 로 소거할 수 있다. 직렬화하면 키 내용이 기록되므로 권장하지 않는다.
 * </p>
 * <pre>
 * MlKemPrivateKey priv = MlKemPrivateKey.decode(pkcs8Bytes);
 * byte[] dk = priv.getDecapsulationKey();
 * try {
 *     byte[] sharedSecret = MlKem.decapsulate(priv.getParameterSet(), dk, ciphertext);
 * } finally {
 *     Zeroizer.wipe(dk);
 *     priv.destroy();
 * }
 * </pre>
 */
public final class MlKemPrivateKey extends JqrlPrivateKey {

    /**
     * 직렬화 버전 번호이다.
     */
    private static final long serialVersionUID = 1L;

    /**
     * 파라미터 셋이다.
     */
    private final MlKemParameterSet parameterSet;

    /**
     * 64바이트 시드이다. 모르면 {@code null} 이다. {@link #destroy()} 에서 지운다.
     */
    private byte[] seed;

    /**
     * 개인키를 만든다. 시드와 확장 키 중 하나 이상을 준다.
     *
     * @param parameterSet 파라미터 셋
     * @param seed 64바이트 시드. 없으면 {@code null}. 복사해서 쓰므로 호출한 쪽에서 지운다.
     * @param expanded 확장 역캡슐화 키. 없으면 {@code null}. 시드에서 만든다. 시드와 함께 주면 서로 맞아야 한다.
     * @throws IllegalArgumentException 둘 다 없거나, 길이가 올바르지 않거나, 서로 맞지 않거나, 확장 키의 해시 검사가 실패한 경우
     */
    public MlKemPrivateKey(MlKemParameterSet parameterSet, byte[] seed, byte[] expanded) {
        super(parameterSet.getName(), "PKCS#8", encodeExpandedForm(parameterSet, seed, expanded));
        this.parameterSet = parameterSet;
        this.seed = seed == null ? null : seed.clone();
    }

    /**
     * PKCS#8 인코딩에서 개인키를 복원한다. 세 가지 형식(expandedKey, seed, both)을 모두 읽는다.
     *
     * @param pkcs8 {@code PrivateKeyInfo} DER 바이트
     * @return 개인키
     * @throws InvalidKeySpecException 형식이 올바르지 않거나, ML-KEM 이 아니거나, 키 내용이 올바르지 않은 경우
     */
    public static MlKemPrivateKey decode(byte[] pkcs8) throws InvalidKeySpecException {
        byte[] content = null;
        byte[] seed = null;
        byte[] expanded = null;
        try {
            PrivateKeyInfo info = PrivateKeyInfo.parse(pkcs8);
            MlKemParameterSet set = MlKemParameterSet.find(info.getAlgorithm().getOid());
            if (set == null) {
                throw new InvalidKeySpecException("ML-KEM 개인키가 아니다 : OID " + info.getAlgorithm().getOid());
            }
            if (info.getAlgorithm().getParameters() != null) {
                throw new InvalidKeySpecException("ML-KEM 알고리즘 식별자에는 파라미터가 없어야 한다.");
            }
            content = info.getPrivateKey();
            DerReader reader = new DerReader(content);
            DerValue value = reader.read();
            reader.requireEnd();
            if (value.getTag() == 0x80) {
                seed = value.getContents();
            } else if (value.getTag() == Der.TAG_OCTET_STRING) {
                expanded = value.getContents();
            } else if (value.getTag() == Der.TAG_SEQUENCE) {
                DerReader inner = value.asSequence();
                seed = inner.read(Der.TAG_OCTET_STRING).asOctetString();
                expanded = inner.read(Der.TAG_OCTET_STRING).asOctetString();
                inner.requireEnd();
            } else {
                throw new InvalidKeySpecException("알 수 없는 ML-KEM 개인키 형식이다.");
            }
            try {
                return new MlKemPrivateKey(set, seed, expanded);
            } catch (IllegalArgumentException e) {
                InvalidKeySpecException wrapped = new InvalidKeySpecException("올바르지 않은 ML-KEM 개인키이다.");
                wrapped.initCause(e);
                throw wrapped;
            }
        } catch (Asn1Exception e) {
            InvalidKeySpecException wrapped = new InvalidKeySpecException("개인키 인코딩을 해석할 수 없다.");
            wrapped.initCause(e);
            throw wrapped;
        } finally {
            Zeroizer.wipe(content);
            Zeroizer.wipe(seed);
            Zeroizer.wipe(expanded);
        }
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
     * 확장 역캡슐화 키({@code dk})를 알려 준다.
     *
     * @return 역캡슐화 키의 복사본. 호출한 쪽에서 쓴 뒤 지운다.
     * @throws IllegalStateException 이미 소거된 키인 경우
     */
    public byte[] getDecapsulationKey() {
        byte[] encoded = getEncodedChecked();
        byte[] content = null;
        try {
            content = PrivateKeyInfo.parse(encoded).getPrivateKey();
            return new DerReader(content).read().getContents();
        } catch (Asn1Exception e) {
            throw new IllegalStateException("저장된 개인키를 해석할 수 없다.");
        } finally {
            Zeroizer.wipe(encoded);
            Zeroizer.wipe(content);
        }
    }

    /**
     * 시드({@code d || z})를 알려 준다. 시드를 모르는 키는 {@code null} 이다.
     *
     * @return 64바이트 시드의 복사본. 모르면 {@code null}
     * @throws IllegalStateException 이미 소거된 키인 경우
     */
    public synchronized byte[] getSeed() {
        if (isDestroyed()) {
            throw new IllegalStateException("이미 소거된 키이다.");
        }
        return seed == null ? null : seed.clone();
    }

    /**
     * 시드 형식(seed)의 PKCS#8 인코딩을 만든다. 가장 작고 키 내용을 언제든 다시 만들 수 있지만, JDK 25 는 읽지 못한다.
     *
     * @return {@code PrivateKeyInfo} DER 바이트. 호출한 쪽에서 쓴 뒤 지운다.
     * @throws IllegalStateException 시드를 모르는 키이거나 이미 소거된 키인 경우
     */
    public byte[] encodeSeedForm() {
        byte[] s = getSeed();
        if (s == null) {
            throw new IllegalStateException("시드를 모르는 키이다.");
        }
        byte[] content = Der.contextSpecific(0, false, s);
        try {
            return new PrivateKeyInfo(new AlgorithmIdentifier(parameterSet.getOid(), null), content).encode();
        } finally {
            Zeroizer.wipe(s);
            Zeroizer.wipe(content);
        }
    }

    /**
     * 시드와 확장 키를 모두 담은 형식(both)의 PKCS#8 인코딩을 만든다.
     *
     * @return {@code PrivateKeyInfo} DER 바이트. 호출한 쪽에서 쓴 뒤 지운다.
     * @throws IllegalStateException 시드를 모르는 키이거나 이미 소거된 키인 경우
     */
    public byte[] encodeBothForm() {
        byte[] s = getSeed();
        if (s == null) {
            throw new IllegalStateException("시드를 모르는 키이다.");
        }
        byte[] dk = getDecapsulationKey();
        byte[] content = Der.sequence(Der.octetString(s), Der.octetString(dk));
        try {
            return new PrivateKeyInfo(new AlgorithmIdentifier(parameterSet.getOid(), null), content).encode();
        } finally {
            Zeroizer.wipe(s);
            Zeroizer.wipe(dk);
            Zeroizer.wipe(content);
        }
    }

    /**
     * 이 개인키와 짝인 캡슐화 키(공개키)를 만든다.
     *
     * @return 공개키
     * @throws IllegalStateException 이미 소거된 키인 경우
     */
    public MlKemPublicKey derivePublicKey() {
        byte[] dk = getDecapsulationKey();
        try {
            return new MlKemPublicKey(parameterSet, MlKem.encapsulationKeyOf(parameterSet, dk));
        } finally {
            Zeroizer.wipe(dk);
        }
    }

    /**
     * 키 내용(인코딩과 시드)을 0 으로 덮어쓴다. 여러 번 불러도 안전하다.
     */
    @Override
    public synchronized void destroy() {
        Zeroizer.wipe(seed);
        seed = null;
        super.destroy();
    }

    /**
     * 소거되지 않았는지 확인하고 인코딩을 꺼낸다.
     *
     * @return 인코딩의 복사본
     * @throws IllegalStateException 이미 소거된 키인 경우
     */
    private byte[] getEncodedChecked() {
        if (isDestroyed()) {
            throw new IllegalStateException("이미 소거된 키이다.");
        }
        return getEncoded();
    }

    /**
     * 확장 키 형식의 PKCS#8 인코딩을 만든다. 시드만 있으면 확장 키를 시드에서 만든다.
     *
     * @param set 파라미터 셋
     * @param seed 시드 ({@code null} 가능)
     * @param expanded 확장 키 ({@code null} 가능)
     * @return {@code PrivateKeyInfo} DER 바이트
     * @throws IllegalArgumentException 올바르지 않은 경우
     */
    private static byte[] encodeExpandedForm(MlKemParameterSet set, byte[] seed, byte[] expanded) {
        if (seed == null && expanded == null) {
            throw new IllegalArgumentException("시드나 확장 키 중 하나는 있어야 한다.");
        }
        if (seed != null && seed.length != MlKemParameterSet.SEED_LENGTH) {
            throw new IllegalArgumentException("시드는 64바이트여야 한다.");
        }
        if (expanded != null) {
            MlKem.checkDecapsulationKey(set, expanded);
        }
        byte[] dk = expanded;
        if (seed != null) {
            byte[] regenerated = MlKem.generateKeyPairFromSeed(set, seed)[1];
            if (expanded != null && !ConstantTime.equals(regenerated, expanded)) {
                Zeroizer.wipe(regenerated);
                throw new IllegalArgumentException("시드와 확장 키가 서로 맞지 않는다.");
            }
            dk = regenerated;
        }
        byte[] content = Der.octetString(dk);
        byte[] encoded = new PrivateKeyInfo(new AlgorithmIdentifier(set.getOid(), null), content).encode();
        Zeroizer.wipe(content);
        if (dk != expanded) {
            Zeroizer.wipe(dk);
        }
        return encoded;
    }
}
