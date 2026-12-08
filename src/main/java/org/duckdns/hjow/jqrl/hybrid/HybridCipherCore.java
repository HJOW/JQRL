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
package org.duckdns.hjow.jqrl.hybrid;

import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.InvalidKeySpecException;

import javax.crypto.BadPaddingException;
import javax.crypto.IllegalBlockSizeException;

import org.duckdns.hjow.jqrl.cipher.CipherCore;
import org.duckdns.hjow.jqrl.kem.MlKemParameterSet;
import org.duckdns.hjow.jqrl.kem.MlKemPrivateKey;
import org.duckdns.hjow.jqrl.kem.MlKemPublicKey;
import org.duckdns.hjow.jqrl.util.Bytes;
import org.duckdns.hjow.jqrl.util.SecureBuffer;
import org.duckdns.hjow.jqrl.util.Zeroizer;

/**
 * {@link HybridEncryption} 을 {@link CipherCore} 로 감싼 엔진이다. 암호화는 받는 사람의 ML-KEM {@link PublicKey} 로,
 * 복호화는 {@link PrivateKey} 로 초기화한다. 키는 JQRL 의 ML-KEM 키이거나 X.509 / PKCS#8 인코딩을 가진 다른 구현의 ML-KEM 키이다.
 * <p>
 * 입력은 {@code doFinal} 에서 한꺼번에 처리한다. 메시지마다 새 KEM 캡슐화를 하므로 같은 객체로 여러 메시지를 이어서 암호화해도 안전하다.
 * (일반 AEAD 암호기와 달리 {@code doFinal} 뒤에 다시 {@code init} 하지 않아도 된다.) 파라미터 명세는 받지 않는다.
 * 키 감싸기({@code WRAP}, {@code UNWRAP})도 지원한다.
 * </p>
 */
public final class HybridCipherCore implements CipherCore {

    /**
     * 이 엔진이 받아들이는 파라미터 셋이다. {@code null} 이면 키가 가진 셋을 따른다.
     */
    private final MlKemParameterSet fixed;

    /**
     * 데이터 암호화에 쓰는 AEAD 번호이다.
     */
    private final int aeadId;

    /**
     * 변환 이름이다.
     */
    private final String transformation;

    /**
     * 초기화한 모드이다. 0 이면 초기화하지 않은 상태이다.
     */
    private int opmode;

    /**
     * 암호화에 쓰는 공개키이다.
     */
    private MlKemPublicKey publicKey;

    /**
     * 복호화에 쓰는 개인키이다.
     */
    private MlKemPrivateKey privateKey;

    /**
     * 난수 발생기이다.
     */
    private SecureRandom random;

    /**
     * 모아 둔 추가 인증 데이터이다.
     */
    private final SecureBuffer aadBuffer = new SecureBuffer();

    /**
     * 모아 둔 입력이다.
     */
    private final SecureBuffer dataBuffer = new SecureBuffer();

    /**
     * 데이터를 넣기 시작했는지 여부이다.
     */
    private boolean dataStarted;

    /**
     * 엔진을 만든다.
     *
     * @param transformation 변환 이름 ({@link #getAlgorithm()} 이 돌려준다)
     * @param fixed 받아들일 파라미터 셋. {@code null} 이면 키를 따른다.
     * @param aeadId AEAD 번호 ({@link HybridEncryption#AEAD_AES_256_GCM} 등)
     */
    public HybridCipherCore(String transformation, MlKemParameterSet fixed, int aeadId) {
        this.transformation = transformation;
        this.fixed = fixed;
        this.aeadId = aeadId;
    }

    /**
     * {@inheritDoc}
     *
     * @return 변환 이름
     */
    public String getAlgorithm() {
        return transformation;
    }

    /**
     * {@inheritDoc}
     *
     * @return 항상 0 (블록 암호가 아니다)
     */
    public int getBlockSize() {
        return 0;
    }

    /**
     * {@inheritDoc}
     *
     * @param key {@inheritDoc}
     * @return 키 내용의 크기(비트)
     * @throws InvalidKeyException {@inheritDoc}
     */
    public int getKeySize(Key key) throws InvalidKeyException {
        if (key instanceof PublicKey) {
            return toPublic((PublicKey) key).getRawKey().length * 8;
        }
        if (key instanceof PrivateKey) {
            MlKemPrivateKey priv = toPrivate((PrivateKey) key);
            byte[] dk = priv.getDecapsulationKey();
            int bits = dk.length * 8;
            Zeroizer.wipe(dk);
            return bits;
        }
        throw new InvalidKeyException("ML-KEM 공개키나 개인키가 필요하다.");
    }

    /**
     * {@inheritDoc}
     *
     * @param opmode {@inheritDoc}
     * @param key 암호화와 키 감싸기는 ML-KEM {@link PublicKey}, 복호화와 키 풀기는 ML-KEM {@link PrivateKey}
     * @param params 반드시 {@code null} 이어야 한다.
     * @param random {@inheritDoc}
     * @throws InvalidKeyException {@inheritDoc}
     * @throws InvalidAlgorithmParameterException 파라미터를 준 경우
     */
    public void init(int opmode, Key key, AlgorithmParameterSpec params, SecureRandom random)
            throws InvalidKeyException, InvalidAlgorithmParameterException {
        if (opmode < ENCRYPT_MODE || opmode > UNWRAP_MODE) {
            throw new java.security.InvalidParameterException("알 수 없는 모드이다 : " + opmode);
        }
        if (params != null) {
            throw new InvalidAlgorithmParameterException("하이브리드 암호화는 파라미터를 받지 않는다.");
        }
        boolean enc = opmode == ENCRYPT_MODE || opmode == WRAP_MODE;
        MlKemPublicKey newPublic = null;
        MlKemPrivateKey newPrivate = null;
        if (enc) {
            if (!(key instanceof PublicKey)) {
                throw new InvalidKeyException("암호화에는 ML-KEM 공개키가 필요하다.");
            }
            newPublic = toPublic((PublicKey) key);
            checkSet(newPublic.getParameterSet());
        } else {
            if (!(key instanceof PrivateKey)) {
                throw new InvalidKeyException("복호화에는 ML-KEM 개인키가 필요하다.");
            }
            newPrivate = toPrivate((PrivateKey) key);
            checkSet(newPrivate.getParameterSet());
        }
        this.opmode = opmode;
        this.publicKey = newPublic;
        this.privateKey = newPrivate;
        this.random = random;
        resetBuffers();
    }

    /**
     * {@inheritDoc}
     *
     * @param data {@inheritDoc}
     * @param offset {@inheritDoc}
     * @param length {@inheritDoc}
     */
    public void updateAad(byte[] data, int offset, int length) {
        checkReady();
        if (dataStarted) {
            throw new IllegalStateException("데이터를 넣은 뒤에는 추가 인증 데이터를 넣을 수 없다.");
        }
        Bytes.checkRange(data.length, offset, length);
        aadBuffer.write(data, offset, length);
    }

    /**
     * {@inheritDoc}
     *
     * @param data {@inheritDoc}
     * @param offset {@inheritDoc}
     * @param length {@inheritDoc}
     * @return 항상 길이 0 인 배열
     */
    public byte[] update(byte[] data, int offset, int length) {
        checkReady();
        Bytes.checkRange(data.length, offset, length);
        dataStarted = true;
        dataBuffer.write(data, offset, length);
        return Bytes.EMPTY;
    }

    /**
     * {@inheritDoc}
     *
     * @param data {@inheritDoc}
     * @param offset {@inheritDoc}
     * @param length {@inheritDoc}
     * @return {@inheritDoc}
     * @throws IllegalBlockSizeException {@inheritDoc}
     * @throws BadPaddingException 복호화에서 형식이나 인증이 맞지 않는 경우
     */
    public byte[] doFinal(byte[] data, int offset, int length) throws IllegalBlockSizeException, BadPaddingException {
        checkReady();
        if (data != null) {
            Bytes.checkRange(data.length, offset, length);
            dataBuffer.write(data, offset, length);
        }
        byte[] input = dataBuffer.toByteArray();
        byte[] aad = aadBuffer.toByteArray();
        try {
            if (publicKey != null) {
                return HybridEncryption.encrypt(publicKey, aeadId, aad, input, random);
            }
            return HybridEncryption.decrypt(privateKey, aad, input);
        } finally {
            Zeroizer.wipe(input);
            Zeroizer.wipe(aad);
            resetBuffers();
        }
    }

    /**
     * {@inheritDoc}
     *
     * @param inputLength {@inheritDoc}
     * @return {@inheritDoc}
     */
    public int getOutputSize(int inputLength) {
        checkReady();
        int total = dataBuffer.size() + inputLength;
        if (publicKey != null) {
            return total + HybridEncryption.overhead(publicKey.getParameterSet());
        }
        return Math.max(0, total - HybridEncryption.overhead(privateKey.getParameterSet()));
    }

    /**
     * {@inheritDoc}
     *
     * @return 항상 {@code null} (nonce 는 메시지마다 공유 비밀에서 유도한다)
     */
    public byte[] getIv() {
        return null;
    }

    /**
     * {@inheritDoc}
     *
     * @return 항상 {@code null}
     */
    public AlgorithmParameterSpec getParameterSpec() {
        return null;
    }

    /**
     * 사용 가능한 상태인지 확인한다.
     *
     * @throws IllegalStateException 초기화하지 않은 경우
     */
    private void checkReady() {
        if (opmode == 0) {
            throw new IllegalStateException("초기화하지 않았다. init 을 먼저 부른다.");
        }
    }

    /**
     * 모아 둔 입력과 추가 인증 데이터를 비운다.
     */
    private void resetBuffers() {
        aadBuffer.reset();
        dataBuffer.reset();
        dataStarted = false;
    }

    /**
     * 고정된 파라미터 셋과 같은지 확인한다.
     *
     * @param set 키의 파라미터 셋
     * @throws InvalidKeyException 다른 경우
     */
    private void checkSet(MlKemParameterSet set) throws InvalidKeyException {
        if (fixed != null && fixed != set) {
            throw new InvalidKeyException(transformation + " 에는 " + fixed.getName() + " 키를 써야 한다 : " + set.getName());
        }
    }

    /**
     * 공개키를 JQRL 의 키로 바꾼다.
     *
     * @param key 공개키
     * @return JQRL 공개키
     * @throws InvalidKeyException 바꿀 수 없는 경우
     */
    private static MlKemPublicKey toPublic(PublicKey key) throws InvalidKeyException {
        if (key instanceof MlKemPublicKey) {
            return (MlKemPublicKey) key;
        }
        byte[] encoded = key.getEncoded();
        if (encoded == null || !"X.509".equalsIgnoreCase(key.getFormat())) {
            throw new InvalidKeyException("X.509 인코딩을 가진 ML-KEM 공개키가 필요하다.");
        }
        try {
            return MlKemPublicKey.decode(encoded);
        } catch (InvalidKeySpecException e) {
            InvalidKeyException wrapped = new InvalidKeyException("ML-KEM 공개키가 아니다.");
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
    private static MlKemPrivateKey toPrivate(PrivateKey key) throws InvalidKeyException {
        if (key instanceof MlKemPrivateKey) {
            return (MlKemPrivateKey) key;
        }
        byte[] encoded = key.getEncoded();
        if (encoded == null || !"PKCS#8".equalsIgnoreCase(key.getFormat())) {
            throw new InvalidKeyException("PKCS#8 인코딩을 가진 ML-KEM 개인키가 필요하다.");
        }
        try {
            return MlKemPrivateKey.decode(encoded);
        } catch (InvalidKeySpecException e) {
            InvalidKeyException wrapped = new InvalidKeyException("ML-KEM 개인키가 아니다.");
            wrapped.initCause(e);
            throw wrapped;
        } finally {
            Zeroizer.wipe(encoded);
        }
    }
}
