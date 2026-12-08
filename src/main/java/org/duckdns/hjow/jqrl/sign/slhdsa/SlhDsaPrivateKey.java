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
package org.duckdns.hjow.jqrl.sign.slhdsa;

import java.security.spec.InvalidKeySpecException;

import org.duckdns.hjow.jqrl.asn1.AlgorithmIdentifier;
import org.duckdns.hjow.jqrl.asn1.Asn1Exception;
import org.duckdns.hjow.jqrl.asn1.Der;
import org.duckdns.hjow.jqrl.asn1.DerReader;
import org.duckdns.hjow.jqrl.asn1.DerValue;
import org.duckdns.hjow.jqrl.asn1.PrivateKeyInfo;
import org.duckdns.hjow.jqrl.key.JqrlPrivateKey;
import org.duckdns.hjow.jqrl.util.Bytes;
import org.duckdns.hjow.jqrl.util.Zeroizer;

/**
 * SLH-DSA 개인키이다. 인코딩({@link #getEncoded()})은 PKCS#8 {@code PrivateKeyInfo} 이다.
 * <p>
 * {@code privateKey} 에는 FIPS 205 의 개인키 {@code SK.seed || SK.prf || PK.seed || PK.root} ({@code 4n} 바이트)를
 * {@code OCTET STRING} 으로 담는다. (IETF LAMPS 규격의 {@code SLH-DSA-PrivateKey} 이다.) 읽을 때는 {@code OCTET STRING} 으로 감싸지 않고
 * {@code 4n} 바이트를 그대로 담은 것도 받는다. 이 객체는 {@link #destroy()} 로 소거할 수 있다.
 * </p>
 * <p>
 * 이 형식은 JDK 25 에 SLH-DSA 가 없어서 다른 구현과 교차 검증하지 못했다. 규격 해석에 따른 것이다.
 * </p>
 */
public final class SlhDsaPrivateKey extends JqrlPrivateKey {

    /**
     * 직렬화 버전 번호이다.
     */
    private static final long serialVersionUID = 1L;

    /**
     * 파라미터 셋이다.
     */
    private final SlhDsaParameterSet parameterSet;

    /**
     * 개인키를 만든다.
     *
     * @param parameterSet 파라미터 셋
     * @param rawKey 원시 개인키 ({@code 4n} 바이트). 복사해서 쓰므로 호출한 쪽에서 지운다.
     * @throws IllegalArgumentException 길이가 올바르지 않은 경우
     */
    public SlhDsaPrivateKey(SlhDsaParameterSet parameterSet, byte[] rawKey) {
        super(parameterSet.getName(), "PKCS#8", encodePkcs8(parameterSet, rawKey));
        this.parameterSet = parameterSet;
    }

    /**
     * PKCS#8 인코딩에서 개인키를 복원한다.
     *
     * @param pkcs8 {@code PrivateKeyInfo} DER 바이트
     * @return 개인키
     * @throws InvalidKeySpecException 형식이 올바르지 않거나 SLH-DSA 가 아닌 경우
     */
    public static SlhDsaPrivateKey decode(byte[] pkcs8) throws InvalidKeySpecException {
        byte[] content = null;
        byte[] raw = null;
        try {
            PrivateKeyInfo info = PrivateKeyInfo.parse(pkcs8);
            SlhDsaParameterSet set = SlhDsaParameterSet.find(info.getAlgorithm().getOid());
            if (set == null) {
                throw new InvalidKeySpecException("SLH-DSA 개인키가 아니다 : OID " + info.getAlgorithm().getOid());
            }
            if (info.getAlgorithm().getParameters() != null) {
                throw new InvalidKeySpecException("SLH-DSA 알고리즘 식별자에는 파라미터가 없어야 한다.");
            }
            content = info.getPrivateKey();
            if (content.length == set.getPrivateKeyLength()) {
                raw = content.clone();
            } else {
                DerReader reader = new DerReader(content);
                DerValue value = reader.read(Der.TAG_OCTET_STRING);
                reader.requireEnd();
                raw = value.getContents();
            }
            try {
                return new SlhDsaPrivateKey(set, raw);
            } catch (IllegalArgumentException e) {
                InvalidKeySpecException wrapped = new InvalidKeySpecException("올바르지 않은 SLH-DSA 개인키이다.");
                wrapped.initCause(e);
                throw wrapped;
            }
        } catch (Asn1Exception e) {
            InvalidKeySpecException wrapped = new InvalidKeySpecException("개인키 인코딩을 해석할 수 없다.");
            wrapped.initCause(e);
            throw wrapped;
        } finally {
            Zeroizer.wipe(content);
            Zeroizer.wipe(raw);
        }
    }

    /**
     * 파라미터 셋을 알려 준다.
     *
     * @return 파라미터 셋
     */
    public SlhDsaParameterSet getParameterSet() {
        return parameterSet;
    }

    /**
     * 원시 개인키({@code SK.seed || SK.prf || PK.seed || PK.root})를 알려 준다.
     *
     * @return 개인키의 복사본. 호출한 쪽에서 쓴 뒤 지운다.
     * @throws IllegalStateException 이미 소거된 키인 경우
     */
    public byte[] getRawKey() {
        if (isDestroyed()) {
            throw new IllegalStateException("이미 소거된 키이다.");
        }
        byte[] encoded = getEncoded();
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
     * 이 개인키와 짝인 공개키를 만든다. 개인키 뒤쪽 {@code 2n} 바이트({@code PK.seed || PK.root})가 공개키이다.
     *
     * @return 공개키
     * @throws IllegalStateException 이미 소거된 키인 경우
     */
    public SlhDsaPublicKey derivePublicKey() {
        byte[] sk = getRawKey();
        try {
            int n = parameterSet.getN();
            return new SlhDsaPublicKey(parameterSet, Bytes.slice(sk, 2 * n, 2 * n));
        } finally {
            Zeroizer.wipe(sk);
        }
    }

    /**
     * PKCS#8 인코딩을 만든다.
     *
     * @param set 파라미터 셋
     * @param raw 원시 개인키
     * @return {@code PrivateKeyInfo} DER 바이트
     * @throws IllegalArgumentException 길이가 올바르지 않은 경우
     */
    private static byte[] encodePkcs8(SlhDsaParameterSet set, byte[] raw) {
        if (raw == null || raw.length != set.getPrivateKeyLength()) {
            throw new IllegalArgumentException("개인키 길이가 올바르지 않다. " + set.getName() + " 은 " + set.getPrivateKeyLength()
                    + "바이트이다.");
        }
        byte[] content = Der.octetString(raw);
        byte[] encoded = new PrivateKeyInfo(new AlgorithmIdentifier(set.getOid(), null), content).encode();
        Zeroizer.wipe(content);
        return encoded;
    }
}
