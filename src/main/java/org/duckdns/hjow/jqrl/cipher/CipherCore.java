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
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;

import javax.crypto.BadPaddingException;
import javax.crypto.IllegalBlockSizeException;

/**
 * JQRL 암호기의 내부 엔진 인터페이스이다. {@link JqrlCipher} 와 {@link CoreCipherSpi} 가 같은 엔진을 공유하도록 한다.
 * <p>
 * 동작은 {@code javax.crypto.Cipher} 와 같다. {@link #init} 으로 초기화하고, 필요하면 {@link #updateAad} 로 추가 인증 데이터를 넣고,
 * {@link #update} 로 데이터를 넣고, {@link #doFinal} 로 끝낸다. 모드 값은 {@code Cipher} 의 상수와 같다.
 * (암호화 1, 복호화 2, 키 감싸기 3, 키 풀기 4)
 * </p>
 * <p>
 * 구현체는 스레드에 안전하지 않다.
 * </p>
 */
public interface CipherCore {

    /**
     * 암호화 모드이다. ({@code Cipher.ENCRYPT_MODE} 와 같은 값)
     */
    int ENCRYPT_MODE = 1;

    /**
     * 복호화 모드이다. ({@code Cipher.DECRYPT_MODE} 와 같은 값)
     */
    int DECRYPT_MODE = 2;

    /**
     * 키 감싸기 모드이다. ({@code Cipher.WRAP_MODE} 와 같은 값)
     */
    int WRAP_MODE = 3;

    /**
     * 키 풀기 모드이다. ({@code Cipher.UNWRAP_MODE} 와 같은 값)
     */
    int UNWRAP_MODE = 4;

    /**
     * 변환 이름을 알려 준다.
     *
     * @return 변환 이름 (예 : {@code "AES_256/GCM/NoPadding"})
     */
    String getAlgorithm();

    /**
     * 블록 크기를 알려 준다.
     *
     * @return 블록 크기(바이트). 스트림 암호는 0 이다.
     */
    int getBlockSize();

    /**
     * 키 크기를 알려 준다.
     *
     * @param key 키
     * @return 키 크기(비트)
     * @throws InvalidKeyException 이 알고리즘에 쓸 수 없는 키인 경우
     */
    int getKeySize(Key key) throws InvalidKeyException;

    /**
     * 초기화한다. 이전 상태는 모두 버린다.
     *
     * @param opmode 모드 (1~4)
     * @param key 키
     * @param params 파라미터 명세. {@code null} 이면 암호화에서는 무작위로 만들고, 복호화에서는 오류이다.
     * @param random 난수 발생기. {@code null} 이면 새 {@link SecureRandom} 을 쓴다.
     * @throws InvalidKeyException 키가 올바르지 않은 경우
     * @throws InvalidAlgorithmParameterException 파라미터가 올바르지 않거나, 같은 키와 nonce 로 다시 암호화하려는 경우
     */
    void init(int opmode, Key key, AlgorithmParameterSpec params, SecureRandom random)
            throws InvalidKeyException, InvalidAlgorithmParameterException;

    /**
     * 추가 인증 데이터를 넣는다. 데이터({@link #update})를 넣기 전에만 부를 수 있다.
     *
     * @param data 데이터 배열
     * @param offset 시작 위치
     * @param length 길이
     * @throws IllegalStateException 초기화하지 않았거나 이미 데이터를 넣은 경우
     */
    void updateAad(byte[] data, int offset, int length);

    /**
     * 데이터를 넣는다. 구현체는 결과를 {@link #doFinal} 에서 한꺼번에 내놓을 수 있으므로 빈 배열이 돌아올 수 있다.
     *
     * @param data 데이터 배열
     * @param offset 시작 위치
     * @param length 길이
     * @return 지금까지 만들어진 출력. 없으면 길이 0 인 배열
     * @throws IllegalStateException 초기화하지 않은 경우
     */
    byte[] update(byte[] data, int offset, int length);

    /**
     * 마지막 데이터를 넣고 끝낸다. 끝낸 뒤에는 {@link #init} 직후와 같은 상태가 된다. (암호화는 다시 초기화해야 한다.)
     *
     * @param data 데이터 배열 ({@code null} 이면 데이터 없음)
     * @param offset 시작 위치
     * @param length 길이
     * @return 남은 출력 전체
     * @throws IllegalStateException 초기화하지 않았거나 다시 초기화해야 하는 경우
     * @throws IllegalBlockSizeException 입력 길이가 올바르지 않은 경우
     * @throws BadPaddingException 복호화에서 인증 태그가 맞지 않는 경우
     */
    byte[] doFinal(byte[] data, int offset, int length) throws IllegalBlockSizeException, BadPaddingException;

    /**
     * 지금까지 넣은 데이터에 {@code inputLength} 바이트를 더 넣었을 때 나올 출력의 최대 길이를 알려 준다.
     *
     * @param inputLength 더 넣을 입력 길이
     * @return 출력 길이(바이트)
     */
    int getOutputSize(int inputLength);

    /**
     * 현재 쓰는 nonce(초기화 벡터)를 알려 준다.
     *
     * @return nonce 의 복사본. 초기화하지 않았으면 {@code null}
     */
    byte[] getIv();

    /**
     * 현재 쓰는 파라미터 명세를 알려 준다. 암호화에서 무작위로 만든 nonce 를 상대에게 전달할 때 쓴다.
     *
     * @return 파라미터 명세. 초기화하지 않았으면 {@code null}
     */
    AlgorithmParameterSpec getParameterSpec();
}
