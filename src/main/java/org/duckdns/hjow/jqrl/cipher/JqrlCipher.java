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

import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;

import javax.crypto.BadPaddingException;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.ShortBufferException;
import javax.crypto.spec.SecretKeySpec;

import org.duckdns.hjow.jqrl.util.Bytes;

/**
 * {@code javax.crypto.Cipher} 와 같은 메소드 구성을 가진 JQRL 의 암호기 파사드이다.
 * <p>
 * Oracle JDK 는 서명되지 않은 Provider 의 {@code Cipher} 를 쓸 수 없게 막는다. 이 클래스는 Provider 를 거치지 않고
 * 같은 엔진을 직접 쓰므로 어느 JVM 에서든 동작한다. 사용법은 {@code Cipher} 와 거의 같다.
 * </p>
 * <pre>
 * JqrlCipher cipher = JqrlCipher.getInstance("AES_256/GCM/NoPadding");
 * cipher.init(JqrlCipher.ENCRYPT_MODE, key);                 // nonce 는 무작위로 만들어진다.
 * cipher.updateAAD(header);                                  // 추가 인증 데이터 (선택)
 * byte[] sealed = cipher.doFinal(plaintext);                 // 암호문 || 태그
 * byte[] nonce = cipher.getIV();                             // 복호화하는 쪽에 함께 전달한다.
 *
 * cipher.init(JqrlCipher.DECRYPT_MODE, key, new AeadParameterSpec(nonce, 128));
 * cipher.updateAAD(header);
 * byte[] plain = cipher.doFinal(sealed);                     // 변조되었으면 BadPaddingException
 * </pre>
 * <p>
 * 지원하는 변환은 {@link CipherFactory} 를 참고한다. 같은 키와 nonce 로 암호화를 두 번 하는 것은 막는다.
 * 이 객체는 스레드에 안전하지 않다.
 * </p>
 */
public final class JqrlCipher {

    /**
     * 암호화 모드이다. {@code Cipher.ENCRYPT_MODE} 와 같은 값이다.
     */
    public static final int ENCRYPT_MODE = CipherCore.ENCRYPT_MODE;

    /**
     * 복호화 모드이다. {@code Cipher.DECRYPT_MODE} 와 같은 값이다.
     */
    public static final int DECRYPT_MODE = CipherCore.DECRYPT_MODE;

    /**
     * 키 감싸기 모드이다. {@code Cipher.WRAP_MODE} 와 같은 값이다.
     */
    public static final int WRAP_MODE = CipherCore.WRAP_MODE;

    /**
     * 키 풀기 모드이다. {@code Cipher.UNWRAP_MODE} 와 같은 값이다.
     */
    public static final int UNWRAP_MODE = CipherCore.UNWRAP_MODE;

    /**
     * 비밀키 종류 값이다. {@code Cipher.SECRET_KEY} 와 같은 값이다. {@link #unwrap} 에 쓴다.
     */
    public static final int SECRET_KEY = 3;

    /**
     * 실제 일을 하는 엔진이다.
     */
    private final CipherCore core;

    /**
     * 엔진을 지정해 만든다. {@link #getInstance(String)} 를 쓰는 편이 쉽다.
     *
     * @param core 초기화 전 상태의 엔진
     */
    public JqrlCipher(CipherCore core) {
        this.core = core;
    }

    /**
     * 변환 이름으로 암호기를 만든다.
     *
     * @param transformation 변환 이름 (예 : {@code "AES_256/GCM/NoPadding"}, {@code "ChaCha20-Poly1305"})
     * @return 초기화 전 상태의 암호기
     * @throws NoSuchAlgorithmException 지원하지 않는 이름인 경우
     */
    public static JqrlCipher getInstance(String transformation) throws NoSuchAlgorithmException {
        return new JqrlCipher(CipherFactory.create(transformation));
    }

    /**
     * 변환 이름을 알려 준다.
     *
     * @return 변환 이름
     */
    public String getAlgorithm() {
        return core.getAlgorithm();
    }

    /**
     * 블록 크기를 알려 준다.
     *
     * @return 블록 크기(바이트). 스트림 암호는 0 이다.
     */
    public int getBlockSize() {
        return core.getBlockSize();
    }

    /**
     * 지금까지 넣은 데이터에 {@code inputLen} 바이트를 더 넣었을 때 나올 출력의 최대 길이를 알려 준다.
     *
     * @param inputLen 더 넣을 입력 길이
     * @return 출력 길이(바이트)
     * @throws IllegalStateException 초기화하지 않은 경우
     */
    public int getOutputSize(int inputLen) {
        return core.getOutputSize(inputLen);
    }

    /**
     * 현재 쓰는 nonce(초기화 벡터)를 알려 준다. 암호화에서 무작위로 만든 nonce 를 상대에게 전달할 때 쓴다.
     *
     * @return nonce 의 복사본. 초기화하지 않았으면 {@code null}
     */
    public byte[] getIV() {
        return core.getIv();
    }

    /**
     * 현재 쓰는 파라미터 명세를 알려 준다. (nonce 와 태그 길이)
     *
     * @return 파라미터 명세. 초기화하지 않았으면 {@code null}
     */
    public AlgorithmParameterSpec getParameterSpec() {
        return core.getParameterSpec();
    }

    /**
     * 키 크기를 알려 준다.
     *
     * @param key 키
     * @return 키 크기(비트)
     * @throws InvalidKeyException 이 알고리즘에 쓸 수 없는 키인 경우
     */
    public int getKeySize(Key key) throws InvalidKeyException {
        return core.getKeySize(key);
    }

    /**
     * 파라미터 없이 초기화한다. 암호화에서는 nonce 를 무작위로 만든다. 복호화에는 쓸 수 없다.
     *
     * @param opmode {@link #ENCRYPT_MODE}, {@link #DECRYPT_MODE}, {@link #WRAP_MODE}, {@link #UNWRAP_MODE}
     * @param key 키
     * @throws InvalidKeyException 키가 올바르지 않거나, 복호화에 nonce 가 없는 경우
     */
    public void init(int opmode, Key key) throws InvalidKeyException {
        init(opmode, key, (SecureRandom) null);
    }

    /**
     * 난수 발생기를 지정해 파라미터 없이 초기화한다.
     *
     * @param opmode 모드
     * @param key 키
     * @param random 난수 발생기. {@code null} 이면 새 {@link SecureRandom} 을 쓴다.
     * @throws InvalidKeyException 키가 올바르지 않거나, 복호화에 nonce 가 없는 경우
     */
    public void init(int opmode, Key key, SecureRandom random) throws InvalidKeyException {
        try {
            core.init(opmode, key, null, random);
        } catch (InvalidAlgorithmParameterException e) {
            InvalidKeyException wrapped = new InvalidKeyException(e.getMessage());
            wrapped.initCause(e);
            throw wrapped;
        }
    }

    /**
     * 파라미터 명세를 지정해 초기화한다.
     *
     * @param opmode 모드
     * @param key 키
     * @param params 파라미터 명세 ({@link org.duckdns.hjow.jqrl.spec.AeadParameterSpec}, {@code IvParameterSpec},
     *        {@code GCMParameterSpec})
     * @throws InvalidKeyException 키가 올바르지 않은 경우
     * @throws InvalidAlgorithmParameterException 파라미터가 올바르지 않거나, 같은 키와 nonce 로 다시 암호화하려는 경우
     */
    public void init(int opmode, Key key, AlgorithmParameterSpec params)
            throws InvalidKeyException, InvalidAlgorithmParameterException {
        core.init(opmode, key, params, null);
    }

    /**
     * 파라미터 명세와 난수 발생기를 지정해 초기화한다.
     *
     * @param opmode 모드
     * @param key 키
     * @param params 파라미터 명세
     * @param random 난수 발생기
     * @throws InvalidKeyException 키가 올바르지 않은 경우
     * @throws InvalidAlgorithmParameterException 파라미터가 올바르지 않은 경우
     */
    public void init(int opmode, Key key, AlgorithmParameterSpec params, SecureRandom random)
            throws InvalidKeyException, InvalidAlgorithmParameterException {
        core.init(opmode, key, params, random);
    }

    /**
     * 추가 인증 데이터를 넣는다. 데이터를 넣기 전에 불러야 한다.
     *
     * @param aad 추가 인증 데이터
     * @throws IllegalStateException 초기화하지 않았거나 이미 데이터를 넣은 경우
     */
    public void updateAAD(byte[] aad) {
        core.updateAad(aad, 0, aad.length);
    }

    /**
     * 추가 인증 데이터의 일부를 넣는다.
     *
     * @param aad 추가 인증 데이터 배열
     * @param offset 시작 위치
     * @param length 길이
     * @throws IllegalStateException 초기화하지 않았거나 이미 데이터를 넣은 경우
     */
    public void updateAAD(byte[] aad, int offset, int length) {
        core.updateAad(aad, offset, length);
    }

    /**
     * 데이터를 넣는다. 출력은 {@code doFinal} 에서 한꺼번에 나오므로 보통 빈 배열이 돌아온다.
     *
     * @param input 입력
     * @return 지금까지 만들어진 출력 (빈 배열일 수 있다)
     * @throws IllegalStateException 초기화하지 않은 경우
     */
    public byte[] update(byte[] input) {
        return core.update(input, 0, input.length);
    }

    /**
     * 데이터의 일부를 넣는다.
     *
     * @param input 입력 배열
     * @param offset 시작 위치
     * @param length 길이
     * @return 지금까지 만들어진 출력 (빈 배열일 수 있다)
     * @throws IllegalStateException 초기화하지 않은 경우
     */
    public byte[] update(byte[] input, int offset, int length) {
        return core.update(input, offset, length);
    }

    /**
     * 지금까지 넣은 데이터로 끝낸다.
     *
     * @return 결과 전체
     * @throws IllegalBlockSizeException 입력 길이가 올바르지 않은 경우
     * @throws BadPaddingException 복호화에서 인증 태그가 맞지 않는 경우
     */
    public byte[] doFinal() throws IllegalBlockSizeException, BadPaddingException {
        return core.doFinal(null, 0, 0);
    }

    /**
     * 마지막 데이터를 넣고 끝낸다.
     *
     * @param input 마지막 입력
     * @return 결과 전체 (암호화는 {@code 암호문 || 태그}, 복호화는 평문)
     * @throws IllegalBlockSizeException 입력 길이가 올바르지 않은 경우
     * @throws BadPaddingException 복호화에서 인증 태그가 맞지 않는 경우
     */
    public byte[] doFinal(byte[] input) throws IllegalBlockSizeException, BadPaddingException {
        return core.doFinal(input, 0, input.length);
    }

    /**
     * 마지막 데이터의 일부를 넣고 끝낸다.
     *
     * @param input 입력 배열
     * @param offset 시작 위치
     * @param length 길이
     * @return 결과 전체
     * @throws IllegalBlockSizeException 입력 길이가 올바르지 않은 경우
     * @throws BadPaddingException 복호화에서 인증 태그가 맞지 않는 경우
     */
    public byte[] doFinal(byte[] input, int offset, int length) throws IllegalBlockSizeException, BadPaddingException {
        return core.doFinal(input, offset, length);
    }

    /**
     * 마지막 데이터를 넣고 끝내서 결과를 주어진 배열에 쓴다. 공간이 모자라면 상태를 바꾸지 않고 예외를 던진다.
     *
     * @param input 입력 배열
     * @param offset 시작 위치
     * @param length 길이
     * @param output 출력 배열
     * @param outputOffset 출력 시작 위치
     * @return 출력한 바이트 수
     * @throws ShortBufferException 출력 공간이 모자란 경우
     * @throws IllegalBlockSizeException 입력 길이가 올바르지 않은 경우
     * @throws BadPaddingException 복호화에서 인증 태그가 맞지 않는 경우
     */
    public int doFinal(byte[] input, int offset, int length, byte[] output, int outputOffset)
            throws ShortBufferException, IllegalBlockSizeException, BadPaddingException {
        if (output == null || outputOffset < 0 || core.getOutputSize(length) > output.length - outputOffset) {
            throw new ShortBufferException("출력 공간이 모자란다.");
        }
        byte[] result = core.doFinal(input, offset, length);
        Bytes.checkRange(output.length, outputOffset, result.length);
        System.arraycopy(result, 0, output, outputOffset, result.length);
        return result.length;
    }

    /**
     * 키를 감싼다. (키의 인코딩을 암호화한다.) {@link #WRAP_MODE} 로 초기화한 뒤에 쓴다.
     *
     * @param key 감쌀 키
     * @return 감싼 결과
     * @throws IllegalBlockSizeException 입력 길이가 올바르지 않은 경우
     * @throws InvalidKeyException 키의 인코딩을 꺼낼 수 없는 경우
     */
    public byte[] wrap(Key key) throws IllegalBlockSizeException, InvalidKeyException {
        byte[] encoded = key.getEncoded();
        if (encoded == null) {
            throw new InvalidKeyException("키의 인코딩을 꺼낼 수 없다.");
        }
        try {
            return core.doFinal(encoded, 0, encoded.length);
        } catch (BadPaddingException e) {
            InvalidKeyException wrapped = new InvalidKeyException("키를 감쌀 수 없다.");
            wrapped.initCause(e);
            throw wrapped;
        }
    }

    /**
     * 감싼 키를 푼다. 비밀키({@link #SECRET_KEY})만 지원한다. {@link #UNWRAP_MODE} 로 초기화한 뒤에 쓴다.
     *
     * @param wrappedKey 감싼 키
     * @param wrappedKeyAlgorithm 풀어낸 키의 알고리즘 이름 (예 : {@code "AES"})
     * @param wrappedKeyType 키 종류. {@link #SECRET_KEY} 만 지원한다.
     * @return 풀어낸 키
     * @throws InvalidKeyException 풀 수 없는 경우 (태그가 맞지 않는 경우 포함)
     * @throws NoSuchAlgorithmException 비밀키가 아닌 종류를 요청한 경우
     */
    public Key unwrap(byte[] wrappedKey, String wrappedKeyAlgorithm, int wrappedKeyType)
            throws InvalidKeyException, NoSuchAlgorithmException {
        if (wrappedKeyType != SECRET_KEY) {
            throw new NoSuchAlgorithmException("비밀키만 풀 수 있다.");
        }
        try {
            return new SecretKeySpec(core.doFinal(wrappedKey, 0, wrappedKey.length), wrappedKeyAlgorithm);
        } catch (BadPaddingException e) {
            InvalidKeyException wrapped = new InvalidKeyException("감싼 키를 풀 수 없다.");
            wrapped.initCause(e);
            throw wrapped;
        } catch (IllegalBlockSizeException e) {
            InvalidKeyException wrapped = new InvalidKeyException("감싼 키를 풀 수 없다.");
            wrapped.initCause(e);
            throw wrapped;
        }
    }
}
