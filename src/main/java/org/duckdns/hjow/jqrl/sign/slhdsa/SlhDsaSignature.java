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
 * SLH-DSA 전자서명의 {@code Signature} SPI 이다. JQRL Provider 에 다음 이름으로 등록되어 있다.
 * <ul>
 * <li>{@code SLH-DSA-SHA2-128f}, {@code SLH-DSA-SHA2-128s}, {@code SLH-DSA-SHAKE-256f} : 해당 파라미터 셋의 키만 받는다.</li>
 * <li>{@code SLH-DSA} : 키가 가진 파라미터 셋을 따른다.</li>
 * </ul>
 * <pre>
 * Signature signer = Signature.getInstance("SLH-DSA-SHA2-128s", "JQRL");
 * signer.initSign(privateKey);
 * signer.update(message);
 * byte[] signature = signer.sign();                 // 기본은 hedged 방식(무작위 값을 섞음), 빈 컨텍스트
 *
 * Signature verifier = Signature.getInstance("SLH-DSA-SHA2-128s", "JQRL");
 * verifier.initVerify(publicKey);
 * verifier.update(message);
 * boolean ok = verifier.verify(signature);
 * </pre>
 * <p>
 * 컨텍스트 문자열, 결정적 서명, 사전 해시(HashSLH-DSA)는 {@code Signature.setParameter(SignatureParameterSpec)} 로 고른다.
 * 키 객체는 JQRL 의 {@link SlhDsaPublicKey}, {@link SlhDsaPrivateKey} 이거나 X.509 / PKCS#8 인코딩을 가진 다른 구현의 SLH-DSA 키이다.
 * 메시지는 {@code sign()} 이나 {@code verify()} 때까지 메모리에 모은다.
 * </p>
 */
public class SlhDsaSignature extends SignatureSpi {

    /**
     * 이 객체가 받아들이는 파라미터 셋이다. {@code null} 이면 키를 따른다.
     */
    private final SlhDsaParameterSet fixed;

    /**
     * 서명 모드의 개인키이다.
     */
    private SlhDsaPrivateKey privateKey;

    /**
     * 검증 모드의 공개키이다.
     */
    private SlhDsaPublicKey publicKey;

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
    protected SlhDsaSignature(SlhDsaParameterSet fixed) {
        this.fixed = fixed;
    }

    /**
     * 검증용으로 초기화한다.
     *
     * @param key SLH-DSA 공개키
     * @throws InvalidKeyException 키가 SLH-DSA 공개키가 아니거나 파라미터 셋이 맞지 않는 경우
     */
    @Override
    protected void engineInitVerify(PublicKey key) throws InvalidKeyException {
        SlhDsaPublicKey converted = toPublic(key);
        checkSet(converted.getParameterSet());
        clear();
        this.publicKey = converted;
    }

    /**
     * 서명용으로 초기화한다.
     *
     * @param key SLH-DSA 개인키
     * @throws InvalidKeyException 키가 SLH-DSA 개인키가 아니거나 파라미터 셋이 맞지 않는 경우
     */
    @Override
    protected void engineInitSign(PrivateKey key) throws InvalidKeyException {
        engineInitSign(key, null);
    }

    /**
     * 난수 발생기를 지정해 서명용으로 초기화한다.
     *
     * @param key SLH-DSA 개인키
     * @param rnd 난수 발생기 ({@code null} 이면 새 {@link SecureRandom} 을 쓴다)
     * @throws InvalidKeyException 키가 SLH-DSA 개인키가 아니거나 파라미터 셋이 맞지 않는 경우
     */
    @Override
    protected void engineInitSign(PrivateKey key, SecureRandom rnd) throws InvalidKeyException {
        SlhDsaPrivateKey converted = toPrivate(key);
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
        byte[] sk = privateKey.getRawKey();
        byte[] rnd = null;
        try {
            byte[] mPrime = formatMessage(data);
            if (!options.isDeterministic()) {
                rnd = new byte[privateKey.getParameterSet().getN()];
                (random == null ? new SecureRandom() : random).nextBytes(rnd);
            }
            return SlhDsa.signInternal(privateKey.getParameterSet(), sk, mPrime, rnd);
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
            return SlhDsa.verifyInternal(publicKey.getParameterSet(), publicKey.getRawKey(), mPrime, sigBytes);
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
            return PreHash.formatPure(options.getContext(), data);
        }
        return SlhDsa.formatPreHash(options.getContext(), options.getPreHash(), data);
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
    private void checkSet(SlhDsaParameterSet set) throws InvalidKeyException {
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
    private static SlhDsaPublicKey toPublic(PublicKey key) throws InvalidKeyException {
        if (key instanceof SlhDsaPublicKey) {
            return (SlhDsaPublicKey) key;
        }
        byte[] encoded = key == null ? null : key.getEncoded();
        if (encoded == null || !"X.509".equalsIgnoreCase(key.getFormat())) {
            throw new InvalidKeyException("X.509 인코딩을 가진 SLH-DSA 공개키가 필요하다.");
        }
        try {
            return SlhDsaPublicKey.decode(encoded);
        } catch (InvalidKeySpecException e) {
            InvalidKeyException wrapped = new InvalidKeyException("SLH-DSA 공개키가 아니다 : " + e.getMessage());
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
    private static SlhDsaPrivateKey toPrivate(PrivateKey key) throws InvalidKeyException {
        if (key instanceof SlhDsaPrivateKey) {
            return (SlhDsaPrivateKey) key;
        }
        byte[] encoded = key == null ? null : key.getEncoded();
        if (encoded == null || !"PKCS#8".equalsIgnoreCase(key.getFormat())) {
            throw new InvalidKeyException("PKCS#8 인코딩을 가진 SLH-DSA 개인키가 필요하다.");
        }
        try {
            return SlhDsaPrivateKey.decode(encoded);
        } catch (InvalidKeySpecException e) {
            InvalidKeyException wrapped = new InvalidKeyException("SLH-DSA 개인키가 아니다 : " + e.getMessage());
            wrapped.initCause(e);
            throw wrapped;
        } finally {
            Zeroizer.wipe(encoded);
        }
    }

    /**
     * 범용 서명기 ({@code SLH-DSA}) 이다. 키가 가진 파라미터 셋을 따른다.
     */
    public static final class Default extends SlhDsaSignature {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Default() {
            super(null);
        }
    }

    /**
     * SLH-DSA-SHA2-128s 전용 서명기이다.
     */
    public static final class Sha2_128s extends SlhDsaSignature {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Sha2_128s() {
            super(SlhDsaParameterSet.SLH_DSA_SHA2_128S);
        }
    }

    /**
     * SLH-DSA-SHA2-128f 전용 서명기이다.
     */
    public static final class Sha2_128f extends SlhDsaSignature {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Sha2_128f() {
            super(SlhDsaParameterSet.SLH_DSA_SHA2_128F);
        }
    }

    /**
     * SLH-DSA-SHA2-192s 전용 서명기이다.
     */
    public static final class Sha2_192s extends SlhDsaSignature {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Sha2_192s() {
            super(SlhDsaParameterSet.SLH_DSA_SHA2_192S);
        }
    }

    /**
     * SLH-DSA-SHA2-192f 전용 서명기이다.
     */
    public static final class Sha2_192f extends SlhDsaSignature {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Sha2_192f() {
            super(SlhDsaParameterSet.SLH_DSA_SHA2_192F);
        }
    }

    /**
     * SLH-DSA-SHA2-256s 전용 서명기이다.
     */
    public static final class Sha2_256s extends SlhDsaSignature {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Sha2_256s() {
            super(SlhDsaParameterSet.SLH_DSA_SHA2_256S);
        }
    }

    /**
     * SLH-DSA-SHA2-256f 전용 서명기이다.
     */
    public static final class Sha2_256f extends SlhDsaSignature {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Sha2_256f() {
            super(SlhDsaParameterSet.SLH_DSA_SHA2_256F);
        }
    }

    /**
     * SLH-DSA-SHAKE-128s 전용 서명기이다.
     */
    public static final class Shake_128s extends SlhDsaSignature {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Shake_128s() {
            super(SlhDsaParameterSet.SLH_DSA_SHAKE_128S);
        }
    }

    /**
     * SLH-DSA-SHAKE-128f 전용 서명기이다.
     */
    public static final class Shake_128f extends SlhDsaSignature {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Shake_128f() {
            super(SlhDsaParameterSet.SLH_DSA_SHAKE_128F);
        }
    }

    /**
     * SLH-DSA-SHAKE-192s 전용 서명기이다.
     */
    public static final class Shake_192s extends SlhDsaSignature {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Shake_192s() {
            super(SlhDsaParameterSet.SLH_DSA_SHAKE_192S);
        }
    }

    /**
     * SLH-DSA-SHAKE-192f 전용 서명기이다.
     */
    public static final class Shake_192f extends SlhDsaSignature {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Shake_192f() {
            super(SlhDsaParameterSet.SLH_DSA_SHAKE_192F);
        }
    }

    /**
     * SLH-DSA-SHAKE-256s 전용 서명기이다.
     */
    public static final class Shake_256s extends SlhDsaSignature {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Shake_256s() {
            super(SlhDsaParameterSet.SLH_DSA_SHAKE_256S);
        }
    }

    /**
     * SLH-DSA-SHAKE-256f 전용 서명기이다.
     */
    public static final class Shake_256f extends SlhDsaSignature {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Shake_256f() {
            super(SlhDsaParameterSet.SLH_DSA_SHAKE_256F);
        }
    }
}
