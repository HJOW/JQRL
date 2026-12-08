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

import java.lang.reflect.Method;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidParameterException;
import java.security.KeyPair;
import java.security.KeyPairGeneratorSpi;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;

import org.duckdns.hjow.jqrl.util.Zeroizer;

/**
 * ML-KEM 키 쌍 생성기의 {@code KeyPairGenerator} SPI 이다. JQRL Provider 에 다음 이름으로 등록되어 있다.
 * <ul>
 * <li>{@code ML-KEM-512}, {@code ML-KEM-768}, {@code ML-KEM-1024} : 해당 파라미터 셋 고정</li>
 * <li>{@code ML-KEM} : 기본은 ML-KEM-768 이며, {@code initialize} 로 다른 셋을 지정할 수 있다.</li>
 * </ul>
 * <pre>
 * KeyPairGenerator gen = KeyPairGenerator.getInstance("ML-KEM-768", "JQRL");
 * KeyPair pair = gen.generateKeyPair();         // 공개키는 MlKemPublicKey(X.509), 개인키는 MlKemPrivateKey(PKCS#8, 시드 형식)
 *
 * KeyPairGenerator any = KeyPairGenerator.getInstance("ML-KEM", "JQRL");
 * any.initialize(new NamedParameterSpec("ML-KEM-1024"));      // JDK 의 NamedParameterSpec 도 받는다.
 * </pre>
 * <p>
 * 키 크기(비트) 방식의 {@code initialize(int)} 는 지원하지 않는다. 파라미터 셋 이름으로 지정한다.
 * </p>
 */
public class MlKemKeyPairGenerator extends KeyPairGeneratorSpi {

    /**
     * 이 생성기가 고정하는 파라미터 셋이다. {@code null} 이면 아무 셋이나 지정할 수 있는 범용 생성기이다.
     */
    private final MlKemParameterSet fixed;

    /**
     * 현재 쓰는 파라미터 셋이다.
     */
    private MlKemParameterSet current;

    /**
     * 난수 발생기이다. {@code null} 이면 키를 만들 때 새 {@link SecureRandom} 을 쓴다.
     */
    private SecureRandom random;

    /**
     * 생성기를 만든다.
     *
     * @param fixed 고정할 파라미터 셋. {@code null} 이면 범용(기본 ML-KEM-768)이다.
     */
    protected MlKemKeyPairGenerator(MlKemParameterSet fixed) {
        this.fixed = fixed;
        this.current = fixed == null ? MlKemParameterSet.ML_KEM_768 : fixed;
    }

    /**
     * 키 크기로는 초기화할 수 없다. 항상 예외를 던진다.
     *
     * @param keysize 키 크기(무시한다)
     * @param rnd 난수 발생기(무시한다)
     * @throws InvalidParameterException 항상
     */
    @Override
    public void initialize(int keysize, SecureRandom rnd) {
        throw new InvalidParameterException("ML-KEM 은 키 크기 대신 파라미터 셋 이름(예 : ML-KEM-768)으로 지정한다.");
    }

    /**
     * 파라미터 셋 이름으로 초기화한다. {@code getName()} 메소드를 가진 명세(JQRL 의 {@code NamedParameterSpec},
     * JDK 11 이상의 {@code NamedParameterSpec})를 받는다.
     *
     * @param params 파라미터 셋 이름을 가진 명세
     * @param rnd 난수 발생기 ({@code null} 가능)
     * @throws InvalidAlgorithmParameterException 이름을 알 수 없거나, 고정된 셋과 다른 경우
     */
    @Override
    public void initialize(AlgorithmParameterSpec params, SecureRandom rnd) throws InvalidAlgorithmParameterException {
        if (params == null) {
            throw new InvalidAlgorithmParameterException("파라미터 명세가 null 이다.");
        }
        String name;
        try {
            Method method = params.getClass().getMethod("getName");
            name = (String) method.invoke(params);
        } catch (Exception e) {
            throw new InvalidAlgorithmParameterException("파라미터 셋 이름을 읽을 수 없는 명세이다 : " + params.getClass().getName());
        }
        MlKemParameterSet set = MlKemParameterSet.find(name);
        if (set == null) {
            throw new InvalidAlgorithmParameterException("알 수 없는 ML-KEM 파라미터 셋이다 : " + name);
        }
        if (fixed != null && fixed != set) {
            throw new InvalidAlgorithmParameterException("이 생성기는 " + fixed.getName() + " 로 고정되어 있다 : " + name);
        }
        this.current = set;
        this.random = rnd;
    }

    /**
     * 키 쌍을 만든다. 개인키는 64바이트 시드 형식으로 저장된다.
     *
     * @return 키 쌍 ({@link MlKemPublicKey}, {@link MlKemPrivateKey})
     */
    @Override
    public KeyPair generateKeyPair() {
        SecureRandom rnd = random == null ? new SecureRandom() : random;
        byte[] seed = new byte[MlKemParameterSet.SEED_LENGTH];
        rnd.nextBytes(seed);
        try {
            MlKemPrivateKey priv = new MlKemPrivateKey(current, seed, null);
            return new KeyPair(priv.derivePublicKey(), priv);
        } finally {
            Zeroizer.wipe(seed);
        }
    }

    /**
     * 범용 생성기 ({@code ML-KEM}) 이다. 기본은 ML-KEM-768 이다.
     */
    public static final class Default extends MlKemKeyPairGenerator {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Default() {
            super(null);
        }
    }

    /**
     * ML-KEM-512 고정 생성기이다.
     */
    public static final class MlKem512 extends MlKemKeyPairGenerator {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public MlKem512() {
            super(MlKemParameterSet.ML_KEM_512);
        }
    }

    /**
     * ML-KEM-768 고정 생성기이다.
     */
    public static final class MlKem768 extends MlKemKeyPairGenerator {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public MlKem768() {
            super(MlKemParameterSet.ML_KEM_768);
        }
    }

    /**
     * ML-KEM-1024 고정 생성기이다.
     */
    public static final class MlKem1024 extends MlKemKeyPairGenerator {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public MlKem1024() {
            super(MlKemParameterSet.ML_KEM_1024);
        }
    }
}
