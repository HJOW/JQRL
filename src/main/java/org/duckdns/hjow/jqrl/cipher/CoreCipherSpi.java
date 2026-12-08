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

import java.security.AlgorithmParameters;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.InvalidParameterSpecException;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.CipherSpi;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.ShortBufferException;
import javax.crypto.spec.SecretKeySpec;

/**
 * {@link CipherCore} 를 {@code javax.crypto.Cipher} 의 SPI 로 연결하는 어댑터이다.
 * JQRL Provider 에 등록되어 {@code Cipher.getInstance("AES_256/GCM/NoPadding", "JQRL")} 처럼 쓰인다.
 * <p>
 * 주의 : Oracle JDK 는 서명되지 않은 Provider 의 {@code Cipher} 를 거부한다. 그런 JVM 에서는 같은 엔진을 쓰는
 * {@link JqrlCipher} 를 쓴다. (OpenJDK 계열은 서명을 검사하지 않는다.)
 * </p>
 * <p>
 * 입력은 {@code doFinal} 에서 한꺼번에 처리하므로 {@code update} 는 빈 출력을 돌려준다.
 * {@code engineGetParameters} 는 {@code null} 을 돌려준다. 무작위로 만든 nonce 는 {@code Cipher.getIV()} 로 얻는다.
 * </p>
 */
public abstract class CoreCipherSpi extends CipherSpi {

    /**
     * 실제 일을 하는 엔진이다.
     */
    private final CipherCore core;

    /**
     * 받아들이는 모드 이름이다. 대소문자는 구분하지 않는다.
     */
    private final String mode;

    /**
     * 받아들이는 패딩 이름이다. 대소문자는 구분하지 않는다.
     */
    private final String padding;

    /**
     * 어댑터를 만든다. 하위 클래스에서만 부른다.
     *
     * @param core 엔진
     * @param mode 받아들이는 모드 이름 (예 : {@code "GCM"})
     * @param padding 받아들이는 패딩 이름 (예 : {@code "NoPadding"})
     */
    protected CoreCipherSpi(CipherCore core, String mode, String padding) {
        this.core = core;
        this.mode = mode;
        this.padding = padding;
    }

    /**
     * 모드를 설정한다. 이 알고리즘이 지원하는 모드가 아니면 거부한다.
     *
     * @param m 모드 이름
     * @throws NoSuchAlgorithmException 지원하지 않는 모드인 경우
     */
    @Override
    protected void engineSetMode(String m) throws NoSuchAlgorithmException {
        if (!mode.equalsIgnoreCase(m)) {
            throw new NoSuchAlgorithmException("지원하지 않는 모드이다 : " + m);
        }
    }

    /**
     * 패딩을 설정한다. 이 알고리즘이 지원하는 패딩이 아니면 거부한다.
     *
     * @param p 패딩 이름
     * @throws NoSuchPaddingException 지원하지 않는 패딩인 경우
     */
    @Override
    protected void engineSetPadding(String p) throws NoSuchPaddingException {
        if (!padding.equalsIgnoreCase(p)) {
            throw new NoSuchPaddingException("지원하지 않는 패딩이다 : " + p);
        }
    }

    /**
     * 블록 크기를 알려 준다.
     *
     * @return 블록 크기(바이트)
     */
    @Override
    protected int engineGetBlockSize() {
        return core.getBlockSize();
    }

    /**
     * 출력 길이의 상한을 알려 준다.
     *
     * @param inputLen 더 넣을 입력 길이
     * @return 출력 길이(바이트)
     */
    @Override
    protected int engineGetOutputSize(int inputLen) {
        return core.getOutputSize(inputLen);
    }

    /**
     * nonce 를 알려 준다.
     *
     * @return nonce. 초기화 전이면 {@code null}
     */
    @Override
    protected byte[] engineGetIV() {
        return core.getIv();
    }

    /**
     * 이 어댑터는 {@code AlgorithmParameters} 를 제공하지 않는다. nonce 는 {@code Cipher.getIV()} 로 얻는다.
     *
     * @return 항상 {@code null}
     */
    @Override
    protected AlgorithmParameters engineGetParameters() {
        return null;
    }

    /**
     * 파라미터 없이 초기화한다. 암호화에서는 nonce 를 무작위로 만든다.
     *
     * @param opmode 모드
     * @param key 키
     * @param random 난수 발생기
     * @throws InvalidKeyException 키가 올바르지 않거나, 복호화에 nonce 가 없는 경우
     */
    @Override
    protected void engineInit(int opmode, Key key, SecureRandom random) throws InvalidKeyException {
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
     * @param params 파라미터 명세
     * @param random 난수 발생기
     * @throws InvalidKeyException 키가 올바르지 않은 경우
     * @throws InvalidAlgorithmParameterException 파라미터가 올바르지 않은 경우
     */
    @Override
    protected void engineInit(int opmode, Key key, AlgorithmParameterSpec params, SecureRandom random)
            throws InvalidKeyException, InvalidAlgorithmParameterException {
        core.init(opmode, key, params, random);
    }

    /**
     * {@code AlgorithmParameters} 를 지정해 초기화한다. GCM 파라미터({@code GCMParameterSpec})로 바꿀 수 있는 경우만 받는다.
     *
     * @param opmode 모드
     * @param key 키
     * @param params 파라미터 ({@code null} 이면 파라미터 없이 초기화한다)
     * @param random 난수 발생기
     * @throws InvalidKeyException 키가 올바르지 않은 경우
     * @throws InvalidAlgorithmParameterException 파라미터를 해석할 수 없는 경우
     */
    @Override
    protected void engineInit(int opmode, Key key, AlgorithmParameters params, SecureRandom random)
            throws InvalidKeyException, InvalidAlgorithmParameterException {
        if (params == null) {
            engineInit(opmode, key, random);
            return;
        }
        AlgorithmParameterSpec spec;
        try {
            Class<?> gcm = Class.forName("javax.crypto.spec.GCMParameterSpec");
            spec = (AlgorithmParameterSpec) params.getParameterSpec(gcm.asSubclass(AlgorithmParameterSpec.class));
        } catch (ClassNotFoundException e) {
            throw new InvalidAlgorithmParameterException("지원하지 않는 AlgorithmParameters 이다.");
        } catch (InvalidParameterSpecException e) {
            throw new InvalidAlgorithmParameterException("AlgorithmParameters 를 파라미터 명세로 바꿀 수 없다.");
        }
        core.init(opmode, key, spec, random);
    }

    /**
     * 데이터를 넣는다.
     *
     * @param input 입력 배열
     * @param inputOffset 시작 위치
     * @param inputLen 길이
     * @return 항상 길이 0 인 배열 (출력은 {@code doFinal} 에서 나온다)
     */
    @Override
    protected byte[] engineUpdate(byte[] input, int inputOffset, int inputLen) {
        return core.update(input, inputOffset, inputLen);
    }

    /**
     * 데이터를 넣는다.
     *
     * @param input 입력 배열
     * @param inputOffset 시작 위치
     * @param inputLen 길이
     * @param output 출력 배열
     * @param outputOffset 출력 시작 위치
     * @return 출력한 바이트 수 (항상 0)
     * @throws ShortBufferException 출력 공간이 모자란 경우 (이 어댑터에서는 발생하지 않는다)
     */
    @Override
    protected int engineUpdate(byte[] input, int inputOffset, int inputLen, byte[] output, int outputOffset)
            throws ShortBufferException {
        byte[] result = core.update(input, inputOffset, inputLen);
        return copyOut(result, output, outputOffset);
    }

    /**
     * 추가 인증 데이터를 넣는다. (자바 7 이상의 {@code Cipher.updateAAD} 가 부른다.)
     *
     * @param src 데이터 배열
     * @param offset 시작 위치
     * @param len 길이
     */
    protected void engineUpdateAAD(byte[] src, int offset, int len) {
        core.updateAad(src, offset, len);
    }

    /**
     * 마지막 데이터를 넣고 끝낸다.
     *
     * @param input 입력 배열
     * @param inputOffset 시작 위치
     * @param inputLen 길이
     * @return 결과 전체
     * @throws IllegalBlockSizeException 입력 길이가 올바르지 않은 경우
     * @throws BadPaddingException 복호화에서 인증 태그가 맞지 않는 경우
     */
    @Override
    protected byte[] engineDoFinal(byte[] input, int inputOffset, int inputLen)
            throws IllegalBlockSizeException, BadPaddingException {
        return core.doFinal(input, inputOffset, inputLen);
    }

    /**
     * 마지막 데이터를 넣고 끝내서 결과를 주어진 배열에 쓴다. 공간이 모자라면 상태를 바꾸지 않고 예외를 던진다.
     *
     * @param input 입력 배열
     * @param inputOffset 시작 위치
     * @param inputLen 길이
     * @param output 출력 배열
     * @param outputOffset 출력 시작 위치
     * @return 출력한 바이트 수
     * @throws ShortBufferException 출력 공간이 모자란 경우
     * @throws IllegalBlockSizeException 입력 길이가 올바르지 않은 경우
     * @throws BadPaddingException 복호화에서 인증 태그가 맞지 않는 경우
     */
    @Override
    protected int engineDoFinal(byte[] input, int inputOffset, int inputLen, byte[] output, int outputOffset)
            throws ShortBufferException, IllegalBlockSizeException, BadPaddingException {
        if (output == null || outputOffset < 0 || core.getOutputSize(inputLen) > output.length - outputOffset) {
            throw new ShortBufferException("출력 공간이 모자란다.");
        }
        byte[] result = core.doFinal(input, inputOffset, inputLen);
        return copyOut(result, output, outputOffset);
    }

    /**
     * 키를 감싼다. 키의 인코딩을 암호화한다.
     *
     * @param key 감쌀 키
     * @return 감싼 결과
     * @throws IllegalBlockSizeException 입력 길이가 올바르지 않은 경우
     * @throws InvalidKeyException 키의 인코딩을 꺼낼 수 없는 경우
     */
    @Override
    protected byte[] engineWrap(Key key) throws IllegalBlockSizeException, InvalidKeyException {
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
     * 감싼 키를 푼다. 비밀키({@code Cipher.SECRET_KEY})만 지원한다.
     *
     * @param wrappedKey 감싼 키
     * @param wrappedKeyAlgorithm 풀어낸 키의 알고리즘 이름
     * @param wrappedKeyType 키 종류 ({@code Cipher.SECRET_KEY} 만 지원)
     * @return 풀어낸 키
     * @throws InvalidKeyException 풀 수 없는 경우 (태그가 맞지 않는 경우 포함)
     * @throws NoSuchAlgorithmException 비밀키가 아닌 종류를 요청한 경우
     */
    @Override
    protected Key engineUnwrap(byte[] wrappedKey, String wrappedKeyAlgorithm, int wrappedKeyType)
            throws InvalidKeyException, NoSuchAlgorithmException {
        if (wrappedKeyType != Cipher.SECRET_KEY) {
            throw new NoSuchAlgorithmException("비밀키만 풀 수 있다.");
        }
        byte[] plain;
        try {
            plain = core.doFinal(wrappedKey, 0, wrappedKey.length);
        } catch (BadPaddingException e) {
            InvalidKeyException wrapped = new InvalidKeyException("감싼 키를 풀 수 없다.");
            wrapped.initCause(e);
            throw wrapped;
        } catch (IllegalBlockSizeException e) {
            InvalidKeyException wrapped = new InvalidKeyException("감싼 키를 풀 수 없다.");
            wrapped.initCause(e);
            throw wrapped;
        }
        return new SecretKeySpec(plain, wrappedKeyAlgorithm);
    }

    /**
     * 키 크기를 알려 준다.
     *
     * @param key 키
     * @return 키 크기(비트)
     * @throws InvalidKeyException 이 알고리즘에 쓸 수 없는 키인 경우
     */
    @Override
    protected int engineGetKeySize(Key key) throws InvalidKeyException {
        return core.getKeySize(key);
    }

    /**
     * 결과를 출력 배열에 복사한다.
     *
     * @param result 결과
     * @param output 출력 배열
     * @param outputOffset 출력 시작 위치
     * @return 복사한 바이트 수
     * @throws ShortBufferException 출력 공간이 모자란 경우
     */
    private static int copyOut(byte[] result, byte[] output, int outputOffset) throws ShortBufferException {
        if (result.length == 0) {
            return 0;
        }
        if (output == null || outputOffset < 0 || result.length > output.length - outputOffset) {
            throw new ShortBufferException("출력 공간이 모자란다.");
        }
        System.arraycopy(result, 0, output, outputOffset, result.length);
        return result.length;
    }
}
