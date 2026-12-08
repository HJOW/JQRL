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
package org.duckdns.hjow.jqrl.cipher;

import java.lang.reflect.Method;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;

import javax.crypto.BadPaddingException;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.spec.IvParameterSpec;

import org.duckdns.hjow.jqrl.digest.KeccakDigest;
import org.duckdns.hjow.jqrl.spec.AeadParameterSpec;
import org.duckdns.hjow.jqrl.symmetric.Aead;
import org.duckdns.hjow.jqrl.symmetric.SymmetricKeys;
import org.duckdns.hjow.jqrl.util.Bytes;
import org.duckdns.hjow.jqrl.util.ConstantTime;
import org.duckdns.hjow.jqrl.util.SecureBuffer;
import org.duckdns.hjow.jqrl.util.Zeroizer;

/**
 * {@link Aead} 알고리즘을 {@link CipherCore} 로 감싼 엔진이다. 입력을 모아 두었다가 {@code doFinal} 에서 한꺼번에 처리한다.
 * (AEAD 는 복호화할 때 태그를 검증하기 전에는 평문을 내보내면 안 되므로, 복호화는 어차피 모아서 처리해야 한다.)
 * <p>
 * 받을 수 있는 파라미터 명세는 {@link AeadParameterSpec}, {@code IvParameterSpec}(태그 기본 길이), 그리고 자바 7 이상의
 * {@code GCMParameterSpec} 이다. 암호화할 때 파라미터를 주지 않으면 nonce 를 무작위로 만든다.
 * </p>
 * <p>
 * 같은 키와 같은 nonce 로 두 번 암호화하는 실수를 막는다. 암호화 {@code doFinal} 이 끝나면 다시 {@code init} 해야 하고,
 * 직전 암호화와 같은 키와 nonce 로 {@code init} 하면 거부한다.
 * </p>
 */
public final class AeadCipherCore implements CipherCore {

    /**
     * 실제 AEAD 알고리즘이다.
     */
    private final Aead aead;

    /**
     * 변환 이름이다.
     */
    private final String transformation;

    /**
     * 블록 크기로 알려 줄 값이다.
     */
    private final int blockSize;

    /**
     * 받아들이는 키 알고리즘 이름이다. 대소문자는 구분하지 않는다.
     */
    private final String keyAlgorithm;

    /**
     * 초기화한 모드이다. 0 이면 초기화하지 않은 상태이다.
     */
    private int opmode;

    /**
     * 암호화 방향인지 여부이다. (암호화와 키 감싸기)
     */
    private boolean encrypting;

    /**
     * 키 바이트이다.
     */
    private byte[] key;

    /**
     * nonce 이다.
     */
    private byte[] nonce;

    /**
     * 태그 길이(바이트)이다.
     */
    private int tagLength;

    /**
     * 모아 둔 추가 인증 데이터이다.
     */
    private final SecureBuffer aadBuffer = new SecureBuffer();

    /**
     * 모아 둔 입력 데이터이다.
     */
    private final SecureBuffer dataBuffer = new SecureBuffer();

    /**
     * 데이터를 넣기 시작했는지 여부이다. 시작한 뒤에는 추가 인증 데이터를 넣을 수 없다.
     */
    private boolean dataStarted;

    /**
     * 암호화를 마쳐서 다시 초기화해야 하는지 여부이다.
     */
    private boolean needsReinit;

    /**
     * 직전에 암호화를 마친 (키, nonce) 의 지문이다. nonce 재사용 검사에 쓴다. 키 자체를 보관하지 않으려고 해시 값만 남긴다.
     */
    private byte[] lastFingerprint;

    /**
     * 엔진을 만든다.
     *
     * @param aead 실제 AEAD 알고리즘
     * @param transformation 변환 이름 ({@link #getAlgorithm()} 이 돌려준다)
     * @param blockSize {@link #getBlockSize()} 가 돌려줄 값
     * @param keyAlgorithm 받아들일 키의 알고리즘 이름 (예 : {@code "AES"}). 대소문자는 구분하지 않는다.
     */
    public AeadCipherCore(Aead aead, String transformation, int blockSize, String keyAlgorithm) {
        this.aead = aead;
        this.transformation = transformation;
        this.blockSize = blockSize;
        this.keyAlgorithm = keyAlgorithm;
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
     * @return 블록 크기
     */
    public int getBlockSize() {
        return blockSize;
    }

    /**
     * {@inheritDoc}
     *
     * @param key {@inheritDoc}
     * @return 키 크기(비트)
     * @throws InvalidKeyException {@inheritDoc}
     */
    public int getKeySize(Key key) throws InvalidKeyException {
        byte[] encoded = checkedKey(key);
        int bits = encoded.length * 8;
        Zeroizer.wipe(encoded);
        return bits;
    }

    /**
     * {@inheritDoc}
     *
     * @param opmode {@inheritDoc}
     * @param key {@inheritDoc}
     * @param params {@inheritDoc}
     * @param random {@inheritDoc}
     * @throws InvalidKeyException {@inheritDoc}
     * @throws InvalidAlgorithmParameterException {@inheritDoc}
     */
    public void init(int opmode, Key key, AlgorithmParameterSpec params, SecureRandom random)
            throws InvalidKeyException, InvalidAlgorithmParameterException {
        if (opmode < ENCRYPT_MODE || opmode > UNWRAP_MODE) {
            throw new java.security.InvalidParameterException("알 수 없는 모드이다 : " + opmode);
        }
        boolean enc = opmode == ENCRYPT_MODE || opmode == WRAP_MODE;
        byte[] newKey = checkedKey(key);
        byte[] newNonce;
        int newTag = aead.getDefaultTagLength();
        try {
            if (params == null) {
                if (!enc) {
                    throw new InvalidAlgorithmParameterException("복호화에는 nonce 를 지정해야 한다.");
                }
                newNonce = SymmetricKeys.randomBytes(aead.getDefaultNonceLength(), random);
            } else if (params instanceof AeadParameterSpec) {
                AeadParameterSpec spec = (AeadParameterSpec) params;
                newNonce = spec.getNonce();
                newTag = spec.getTagLengthBits() / 8;
            } else if (params instanceof IvParameterSpec) {
                newNonce = ((IvParameterSpec) params).getIV();
            } else if ("javax.crypto.spec.GCMParameterSpec".equals(params.getClass().getName())) {
                newNonce = (byte[]) invoke(params, "getIV");
                newTag = ((Integer) invoke(params, "getTLen")).intValue() / 8;
            } else {
                throw new InvalidAlgorithmParameterException("지원하지 않는 파라미터 명세이다 : " + params.getClass().getName());
            }
            if (!aead.isValidNonceLength(newNonce.length)) {
                throw new InvalidAlgorithmParameterException("이 알고리즘에서 쓸 수 없는 nonce 길이이다 : " + newNonce.length);
            }
            if (!aead.isValidTagLength(newTag)) {
                throw new InvalidAlgorithmParameterException("이 알고리즘에서 쓸 수 없는 태그 길이이다 : " + newTag);
            }
            if (enc && lastFingerprint != null) {
                byte[] candidate = fingerprint(newKey, newNonce);
                boolean reused = ConstantTime.equals(lastFingerprint, candidate);
                Zeroizer.wipe(candidate);
                if (reused) {
                    throw new InvalidAlgorithmParameterException("같은 키와 nonce 로 다시 암호화할 수 없다. 새 nonce 를 쓴다.");
                }
            }
        } catch (InvalidAlgorithmParameterException e) {
            Zeroizer.wipe(newKey);
            throw e;
        }
        clearState();
        this.opmode = opmode;
        this.encrypting = enc;
        this.key = newKey;
        this.nonce = newNonce;
        this.tagLength = newTag;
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
     * @return 항상 길이 0 인 배열 (출력은 {@code doFinal} 에서 한꺼번에 나온다)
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
     * @throws BadPaddingException {@inheritDoc}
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
            if (encrypting) {
                byte[] out = aead.encrypt(key, nonce, aad, input, tagLength);
                lastFingerprint = fingerprint(key, nonce);
                needsReinit = true;
                return out;
            }
            return aead.decrypt(key, nonce, aad, input, tagLength);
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
        if (encrypting) {
            return total + tagLength;
        }
        return Math.max(0, total - tagLength);
    }

    /**
     * {@inheritDoc}
     *
     * @return {@inheritDoc}
     */
    public byte[] getIv() {
        return nonce == null ? null : nonce.clone();
    }

    /**
     * {@inheritDoc}
     *
     * @return {@link AeadParameterSpec}
     */
    public AlgorithmParameterSpec getParameterSpec() {
        return nonce == null ? null : new AeadParameterSpec(nonce, tagLength * 8);
    }

    /**
     * 키를 검사하고 인코딩을 꺼낸다.
     *
     * @param key 키
     * @return 키 바이트 (호출자가 소거한다)
     * @throws InvalidKeyException 올바르지 않은 키인 경우
     */
    private byte[] checkedKey(Key key) throws InvalidKeyException {
        if (key == null) {
            throw new InvalidKeyException("키가 null 이다.");
        }
        if (!keyAlgorithm.equalsIgnoreCase(key.getAlgorithm())) {
            throw new InvalidKeyException("이 알고리즘에는 \"" + keyAlgorithm + "\" 키를 써야 한다.");
        }
        byte[] encoded = key.getEncoded();
        if (encoded == null) {
            throw new InvalidKeyException("키 내용을 꺼낼 수 없는 키이다.");
        }
        if (encoded.length != aead.getKeyLength()) {
            Zeroizer.wipe(encoded);
            throw new InvalidKeyException("키 길이는 " + aead.getKeyLength() + "바이트여야 한다.");
        }
        return encoded;
    }

    /**
     * 사용 가능한 상태인지 확인한다.
     *
     * @throws IllegalStateException 초기화하지 않았거나 다시 초기화해야 하는 경우
     */
    private void checkReady() {
        if (opmode == 0) {
            throw new IllegalStateException("초기화하지 않았다. init 을 먼저 부른다.");
        }
        if (needsReinit) {
            throw new IllegalStateException("암호화를 마쳤다. 새 nonce 로 다시 init 해야 한다.");
        }
    }

    /**
     * 모아 둔 입력과 추가 인증 데이터를 비우고 처음 상태(추가 인증 데이터 입력 가능)로 되돌린다.
     */
    private void resetBuffers() {
        aadBuffer.reset();
        dataBuffer.reset();
        dataStarted = false;
    }

    /**
     * 키와 버퍼를 포함한 모든 상태를 지운다. 직전 암호화 기록은 남긴다.
     */
    private void clearState() {
        Zeroizer.wipe(key);
        key = null;
        nonce = null;
        opmode = 0;
        needsReinit = false;
        resetBuffers();
    }

    /**
     * 키와 nonce 를 해시한 지문(SHA3-256)을 만든다. 같은 키와 nonce 인지 비교하는 데 쓴다.
     *
     * @param key 키
     * @param nonce nonce
     * @return 32바이트 지문
     */
    private static byte[] fingerprint(byte[] key, byte[] nonce) {
        byte[] joined = Bytes.concat(Bytes.intToBigEndian(key.length), key, nonce);
        byte[] digest = new KeccakDigest.Sha3_256().digest(joined);
        Zeroizer.wipe(joined);
        return digest;
    }

    /**
     * 인자 없는 메소드를 리플렉션으로 부른다. 자바 6 에는 없는 클래스를 다루기 위해 쓴다.
     *
     * @param target 대상 객체
     * @param name 메소드 이름
     * @return 반환값
     * @throws InvalidAlgorithmParameterException 호출에 실패한 경우
     */
    private static Object invoke(Object target, String name) throws InvalidAlgorithmParameterException {
        try {
            Method method = target.getClass().getMethod(name);
            return method.invoke(target);
        } catch (Exception e) {
            throw new InvalidAlgorithmParameterException("파라미터 명세를 읽을 수 없다 : " + name);
        }
    }
}
