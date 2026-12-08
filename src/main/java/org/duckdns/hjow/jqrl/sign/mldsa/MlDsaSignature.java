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

import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.InvalidParameterException;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.SignatureException;
import java.security.SignatureSpi;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.InvalidKeySpecException;

import org.duckdns.hjow.jqrl.sign.PreHash;
import org.duckdns.hjow.jqrl.spec.SignatureParameterSpec;
import org.duckdns.hjow.jqrl.util.SecureBuffer;
import org.duckdns.hjow.jqrl.util.Zeroizer;

/**
 * ML-DSA 전자서명의 {@code Signature} SPI 이다. JQRL Provider 에 다음 이름으로 등록되어 있다.
 * <ul>
 * <li>{@code ML-DSA-44}, {@code ML-DSA-65}, {@code ML-DSA-87} : 해당 파라미터 셋의 키만 받는다.</li>
 * <li>{@code ML-DSA} : 키가 가진 파라미터 셋을 따른다.</li>
 * </ul>
 * <pre>
 * Signature signer = Signature.getInstance("ML-DSA-65", "JQRL");
 * signer.initSign(privateKey);
 * signer.update(message);
 * byte[] signature = signer.sign();                 // 기본은 hedged 방식(무작위 값을 섞음), 빈 컨텍스트
 *
 * Signature verifier = Signature.getInstance("ML-DSA-65", "JQRL");
 * verifier.initVerify(publicKey);
 * verifier.update(message);
 * boolean ok = verifier.verify(signature);
 * </pre>
 * <p>
 * 컨텍스트 문자열, 결정적 서명, 사전 해시(HashML-DSA)는 {@code Signature.setParameter(SignatureParameterSpec)} 로 고른다.
 * 키 객체는 JQRL 의 {@link MlDsaPublicKey}, {@link MlDsaPrivateKey} 이거나 X.509 / PKCS#8 인코딩을 가진 다른 구현의 ML-DSA 키이다.
 * 메시지는 {@code sign()} 이나 {@code verify()} 때까지 메모리에 모은다.
 * </p>
 */
public class MlDsaSignature extends SignatureSpi {

    /**
     * 이 객체가 받아들이는 파라미터 셋이다. {@code null} 이면 키를 따른다.
     */
    private final MlDsaParameterSet fixed;

    /**
     * 서명 모드의 개인키이다.
     */
    private MlDsaPrivateKey privateKey;

    /**
     * 검증 모드의 공개키이다.
     */
    private MlDsaPublicKey publicKey;

    /**
     * 서명할 때 쓸 난수 발생기이다. {@code null} 이면 새로 만든다.
     */
    private SecureRandom random;

    /**
     * 서명 옵션이다. 기본은 hedged, 순수 방식, 빈 컨텍스트이다.
     */
    private SignatureParameterSpec options = new SignatureParameterSpec(null, false, null);

    /**
     * 지금까지 받은 메시지이다.
     */
    private final SecureBuffer message = new SecureBuffer();

    /**
     * 서명 SPI 를 만든다.
     *
     * @param fixed 받아들일 파라미터 셋. {@code null} 이면 키를 따른다.
     */
    protected MlDsaSignature(MlDsaParameterSet fixed) {
        this.fixed = fixed;
    }

    /**
     * 검증용으로 초기화한다.
     *
     * @param key ML-DSA 공개키
     * @throws InvalidKeyException 키가 ML-DSA 공개키가 아니거나 파라미터 셋이 맞지 않는 경우
     */
    @Override
    protected void engineInitVerify(PublicKey key) throws InvalidKeyException {
        MlDsaPublicKey converted = toPublic(key);
        checkSet(converted.getParameterSet());
        clear();
        this.publicKey = converted;
    }

    /**
     * 서명용으로 초기화한다.
     *
     * @param key ML-DSA 개인키
     * @throws InvalidKeyException 키가 ML-DSA 개인키가 아니거나 파라미터 셋이 맞지 않는 경우
     */
    @Override
    protected void engineInitSign(PrivateKey key) throws InvalidKeyException {
        engineInitSign(key, null);
    }

    /**
     * 난수 발생기를 지정해 서명용으로 초기화한다.
     *
     * @param key ML-DSA 개인키
     * @param rnd 난수 발생기 ({@code null} 이면 새 {@link SecureRandom} 을 쓴다)
     * @throws InvalidKeyException 키가 ML-DSA 개인키가 아니거나 파라미터 셋이 맞지 않는 경우
     */
    @Override
    protected void engineInitSign(PrivateKey key, SecureRandom rnd) throws InvalidKeyException {
        MlDsaPrivateKey converted = toPrivate(key);
        checkSet(converted.getParameterSet());
        clear();
        this.privateKey = converted;
        this.random = rnd;
    }

    /**
     * 메시지 바이트 하나를 받는다.
     *
     * @param b 바이트
     * @throws SignatureException 초기화하지 않은 경우
     */
    @Override
    protected void engineUpdate(byte b) throws SignatureException {
        checkInitialized();
        message.write(b);
    }

    /**
     * 메시지 조각을 받는다.
     *
     * @param b 배열
     * @param off 시작 위치
     * @param len 길이
     * @throws SignatureException 초기화하지 않은 경우
     */
    @Override
    protected void engineUpdate(byte[] b, int off, int len) throws SignatureException {
        checkInitialized();
        message.write(b, off, len);
    }

    /**
     * 지금까지 받은 메시지에 서명한다. 서명한 뒤에는 같은 키로 새 메시지를 받을 수 있는 상태로 돌아간다.
     *
     * @return 서명
     * @throws SignatureException 서명용으로 초기화하지 않았거나 서명에 실패한 경우
     */
    @Override
    protected byte[] engineSign() throws SignatureException {
        if (privateKey == null) {
            throw new SignatureException("서명용으로 초기화하지 않았다.");
        }
        byte[] data = message.toByteArray();
        message.reset();
        byte[] sk = privateKey.getExpandedKey();
        byte[] rnd = new byte[32];
        try {
            byte[] mPrime = formatMessage(data);
            if (!options.isDeterministic()) {
                (random == null ? new SecureRandom() : random).nextBytes(rnd);
            }
            return MlDsa.signInternal(privateKey.getParameterSet(), sk, mPrime, rnd);
        } catch (NoSuchAlgorithmException e) {
            throw new SignatureException("사전 해시를 쓸 수 없다 : " + e.getMessage());
        } catch (IllegalArgumentException e) {
            throw new SignatureException(e.getMessage());
        } finally {
            Zeroizer.wipe(sk);
            Zeroizer.wipe(rnd);
            Zeroizer.wipe(data);
        }
    }

    /**
     * 지금까지 받은 메시지의 서명을 검증한다. 검증한 뒤에는 같은 키로 새 메시지를 받을 수 있는 상태로 돌아간다.
     *
     * @param sigBytes 서명
     * @return 올바른 서명이면 {@code true}. 길이가 맞지 않는 서명도 {@code false} 이다.
     * @throws SignatureException 검증용으로 초기화하지 않았거나 사전 해시를 쓸 수 없는 경우
     */
    @Override
    protected boolean engineVerify(byte[] sigBytes) throws SignatureException {
        if (publicKey == null) {
            throw new SignatureException("검증용으로 초기화하지 않았다.");
        }
        byte[] data = message.toByteArray();
        message.reset();
        try {
            byte[] mPrime = formatMessage(data);
            return MlDsa.verifyInternal(publicKey.getParameterSet(), publicKey.getRawKey(), mPrime, sigBytes);
        } catch (NoSuchAlgorithmException e) {
            throw new SignatureException("사전 해시를 쓸 수 없다 : " + e.getMessage());
        } finally {
            Zeroizer.wipe(data);
        }
    }

    /**
     * 서명 옵션을 지정한다.
     *
     * @param params {@link SignatureParameterSpec}
     * @throws InvalidAlgorithmParameterException 지원하지 않는 명세이거나 사전 해시 이름을 알 수 없는 경우
     */
    @Override
    protected void engineSetParameter(AlgorithmParameterSpec params) throws InvalidAlgorithmParameterException {
        if (!(params instanceof SignatureParameterSpec)) {
            throw new InvalidAlgorithmParameterException("SignatureParameterSpec 만 지원한다.");
        }
        SignatureParameterSpec spec = (SignatureParameterSpec) params;
        if (spec.getPreHash() != null) {
            try {
                PreHash.canonicalHash(spec.getPreHash());
            } catch (NoSuchAlgorithmException e) {
                throw new InvalidAlgorithmParameterException(e.getMessage());
            }
        }
        this.options = spec;
    }

    /**
     * 문자열 이름 방식의 파라미터는 지원하지 않는다.
     *
     * @param param 이름
     * @param value 값
     * @throws InvalidParameterException 항상
     * @deprecated {@code Signature.setParameter(String, Object)} 의 SPI 쪽 짝이다. 대신 {@code SignatureParameterSpec} 을 쓴다.
     */
    @Override
    @Deprecated
    protected void engineSetParameter(String param, Object value) {
        throw new InvalidParameterException("SignatureParameterSpec 으로 지정한다.");
    }

    /**
     * 문자열 이름 방식의 파라미터는 지원하지 않는다.
     *
     * @param param 이름
     * @return 반환하지 않는다.
     * @throws InvalidParameterException 항상
     * @deprecated {@code Signature.getParameter(String)} 의 SPI 쪽 짝이다.
     */
    @Override
    @Deprecated
    protected Object engineGetParameter(String param) {
        throw new InvalidParameterException("지원하지 않는다.");
    }

    /**
     * 서명 대상 {@code M'} 을 만든다.
     *
     * @param data 메시지
     * @return {@code M'}
     * @throws NoSuchAlgorithmException 사전 해시를 쓸 수 없는 경우
     */
    private byte[] formatMessage(byte[] data) throws NoSuchAlgorithmException {
        if (options.getPreHash() == null) {
            return MlDsa.formatPure(options.getContext(), data);
        }
        return MlDsa.formatPreHash(options.getContext(), options.getPreHash(), data);
    }

    /**
     * 초기화했는지 확인한다.
     *
     * @throws SignatureException 초기화하지 않은 경우
     */
    private void checkInitialized() throws SignatureException {
        if (privateKey == null && publicKey == null) {
            throw new SignatureException("초기화하지 않았다.");
        }
    }

    /**
     * 키와 받은 메시지를 비운다. 서명 옵션은 유지한다.
     */
    private void clear() {
        privateKey = null;
        publicKey = null;
        random = null;
        message.reset();
    }

    /**
     * 요청한 파라미터 셋과 키의 셋이 같은지 확인한다.
     *
     * @param set 키의 파라미터 셋
     * @throws InvalidKeyException 다른 경우
     */
    private void checkSet(MlDsaParameterSet set) throws InvalidKeyException {
        if (fixed != null && fixed != set) {
            throw new InvalidKeyException("이 서명기는 " + fixed.getName() + " 키만 받는다 : " + set.getName());
        }
    }

    /**
     * 공개키를 JQRL 의 키로 바꾼다.
     *
     * @param key 공개키
     * @return JQRL 공개키
     * @throws InvalidKeyException 바꿀 수 없는 경우
     */
    private static MlDsaPublicKey toPublic(PublicKey key) throws InvalidKeyException {
        if (key instanceof MlDsaPublicKey) {
            return (MlDsaPublicKey) key;
        }
        byte[] encoded = key == null ? null : key.getEncoded();
        if (encoded == null || !"X.509".equalsIgnoreCase(key.getFormat())) {
            throw new InvalidKeyException("X.509 인코딩을 가진 ML-DSA 공개키가 필요하다.");
        }
        try {
            return MlDsaPublicKey.decode(encoded);
        } catch (InvalidKeySpecException e) {
            InvalidKeyException wrapped = new InvalidKeyException("ML-DSA 공개키가 아니다 : " + e.getMessage());
            wrapped.initCause(e);
            throw wrapped;
        }
    }

    /**
     * 개인키를 JQRL 의 키로 바꾼다.
     *
     * @param key 개인키
     * @return JQRL 개인키
     * @throws InvalidKeyException 바꿀 수 없는 경우
     */
    private static MlDsaPrivateKey toPrivate(PrivateKey key) throws InvalidKeyException {
        if (key instanceof MlDsaPrivateKey) {
            return (MlDsaPrivateKey) key;
        }
        byte[] encoded = key == null ? null : key.getEncoded();
        if (encoded == null || !"PKCS#8".equalsIgnoreCase(key.getFormat())) {
            throw new InvalidKeyException("PKCS#8 인코딩을 가진 ML-DSA 개인키가 필요하다.");
        }
        try {
            return MlDsaPrivateKey.decode(encoded);
        } catch (InvalidKeySpecException e) {
            InvalidKeyException wrapped = new InvalidKeyException("ML-DSA 개인키가 아니다 : " + e.getMessage());
            wrapped.initCause(e);
            throw wrapped;
        } finally {
            Zeroizer.wipe(encoded);
        }
    }

    /**
     * 범용 서명기 ({@code ML-DSA}) 이다. 키가 가진 파라미터 셋을 따른다.
     */
    public static final class Default extends MlDsaSignature {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Default() {
            super(null);
        }
    }

    /**
     * ML-DSA-44 전용 서명기이다.
     */
    public static final class MlDsa44 extends MlDsaSignature {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public MlDsa44() {
            super(MlDsaParameterSet.ML_DSA_44);
        }
    }

    /**
     * ML-DSA-65 전용 서명기이다.
     */
    public static final class MlDsa65 extends MlDsaSignature {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public MlDsa65() {
            super(MlDsaParameterSet.ML_DSA_65);
        }
    }

    /**
     * ML-DSA-87 전용 서명기이다.
     */
    public static final class MlDsa87 extends MlDsaSignature {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public MlDsa87() {
            super(MlDsaParameterSet.ML_DSA_87);
        }
    }
}
