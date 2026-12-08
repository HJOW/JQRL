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

import java.lang.reflect.Method;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidParameterException;
import java.security.KeyPair;
import java.security.KeyPairGeneratorSpi;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;

import org.duckdns.hjow.jqrl.util.Zeroizer;

/**
 * SLH-DSA 키 쌍 생성기의 {@code KeyPairGenerator} SPI 이다. JQRL Provider 에 다음 이름으로 등록되어 있다.
 * <ul>
 * <li>{@code SLH-DSA-SHA2-128s} 처럼 12종의 파라미터 셋 이름 : 해당 셋으로 고정</li>
 * <li>{@code SLH-DSA} : 기본은 SLH-DSA-SHA2-128s 이며, {@code initialize} 로 다른 셋을 지정할 수 있다.</li>
 * </ul>
 * <pre>
 * KeyPairGenerator gen = KeyPairGenerator.getInstance("SLH-DSA-SHAKE-128f", "JQRL");
 * KeyPair pair = gen.generateKeyPair();
 *
 * KeyPairGenerator any = KeyPairGenerator.getInstance("SLH-DSA", "JQRL");
 * any.initialize(new NamedParameterSpec("SLH-DSA-SHA2-256f"));
 * </pre>
 * <p>
 * 키 크기(비트) 방식의 {@code initialize(int)} 는 지원하지 않는다. 작은 서명(s) 셋은 키 생성에 해시를 수십만 번 계산해서 1초 안팎이 걸린다.
 * </p>
 */
public class SlhDsaKeyPairGenerator extends KeyPairGeneratorSpi {

    /**
     * 이 생성기가 고정하는 파라미터 셋이다. {@code null} 이면 아무 셋이나 지정할 수 있는 범용 생성기이다.
     */
    private final SlhDsaParameterSet fixed;

    /**
     * 현재 쓰는 파라미터 셋이다.
     */
    private SlhDsaParameterSet current;

    /**
     * 난수 발생기이다.
     */
    private SecureRandom random;

    /**
     * 생성기를 만든다.
     *
     * @param fixed 고정할 파라미터 셋. {@code null} 이면 범용(기본 SLH-DSA-SHA2-128s)이다.
     */
    protected SlhDsaKeyPairGenerator(SlhDsaParameterSet fixed) {
        this.fixed = fixed;
        this.current = fixed == null ? SlhDsaParameterSet.SLH_DSA_SHA2_128S : fixed;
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
        throw new InvalidParameterException("SLH-DSA 는 키 크기 대신 파라미터 셋 이름(예 : SLH-DSA-SHA2-128s)으로 지정한다.");
    }

    /**
     * 파라미터 셋 이름으로 초기화한다. {@code getName()} 메소드를 가진 명세를 받는다.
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
        SlhDsaParameterSet set = SlhDsaParameterSet.find(name);
        if (set == null) {
            throw new InvalidAlgorithmParameterException("알 수 없는 SLH-DSA 파라미터 셋이다 : " + name);
        }
        if (fixed != null && fixed != set) {
            throw new InvalidAlgorithmParameterException("이 생성기는 " + fixed.getName() + " 로 고정되어 있다 : " + name);
        }
        this.current = set;
        this.random = rnd;
    }

    /**
     * 키 쌍을 만든다.
     *
     * @return 키 쌍 ({@link SlhDsaPublicKey}, {@link SlhDsaPrivateKey})
     */
    @Override
    public KeyPair generateKeyPair() {
        byte[][] pair = SlhDsa.generateKeyPair(current, random);
        try {
            return new KeyPair(new SlhDsaPublicKey(current, pair[0]), new SlhDsaPrivateKey(current, pair[1]));
        } finally {
            Zeroizer.wipe(pair[1]);
        }
    }

    /**
     * 범용 생성기 ({@code SLH-DSA}) 이다. 기본은 SLH-DSA-SHA2-128s 이다.
     */
    public static final class Default extends SlhDsaKeyPairGenerator {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Default() {
            super(null);
        }
    }

    /**
     * SLH-DSA-SHA2-128s 전용 키 쌍 생성기이다.
     */
    public static final class Sha2_128s extends SlhDsaKeyPairGenerator {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Sha2_128s() {
            super(SlhDsaParameterSet.SLH_DSA_SHA2_128S);
        }
    }

    /**
     * SLH-DSA-SHA2-128f 전용 키 쌍 생성기이다.
     */
    public static final class Sha2_128f extends SlhDsaKeyPairGenerator {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Sha2_128f() {
            super(SlhDsaParameterSet.SLH_DSA_SHA2_128F);
        }
    }

    /**
     * SLH-DSA-SHA2-192s 전용 키 쌍 생성기이다.
     */
    public static final class Sha2_192s extends SlhDsaKeyPairGenerator {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Sha2_192s() {
            super(SlhDsaParameterSet.SLH_DSA_SHA2_192S);
        }
    }

    /**
     * SLH-DSA-SHA2-192f 전용 키 쌍 생성기이다.
     */
    public static final class Sha2_192f extends SlhDsaKeyPairGenerator {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Sha2_192f() {
            super(SlhDsaParameterSet.SLH_DSA_SHA2_192F);
        }
    }

    /**
     * SLH-DSA-SHA2-256s 전용 키 쌍 생성기이다.
     */
    public static final class Sha2_256s extends SlhDsaKeyPairGenerator {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Sha2_256s() {
            super(SlhDsaParameterSet.SLH_DSA_SHA2_256S);
        }
    }

    /**
     * SLH-DSA-SHA2-256f 전용 키 쌍 생성기이다.
     */
    public static final class Sha2_256f extends SlhDsaKeyPairGenerator {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Sha2_256f() {
            super(SlhDsaParameterSet.SLH_DSA_SHA2_256F);
        }
    }

    /**
     * SLH-DSA-SHAKE-128s 전용 키 쌍 생성기이다.
     */
    public static final class Shake_128s extends SlhDsaKeyPairGenerator {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Shake_128s() {
            super(SlhDsaParameterSet.SLH_DSA_SHAKE_128S);
        }
    }

    /**
     * SLH-DSA-SHAKE-128f 전용 키 쌍 생성기이다.
     */
    public static final class Shake_128f extends SlhDsaKeyPairGenerator {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Shake_128f() {
            super(SlhDsaParameterSet.SLH_DSA_SHAKE_128F);
        }
    }

    /**
     * SLH-DSA-SHAKE-192s 전용 키 쌍 생성기이다.
     */
    public static final class Shake_192s extends SlhDsaKeyPairGenerator {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Shake_192s() {
            super(SlhDsaParameterSet.SLH_DSA_SHAKE_192S);
        }
    }

    /**
     * SLH-DSA-SHAKE-192f 전용 키 쌍 생성기이다.
     */
    public static final class Shake_192f extends SlhDsaKeyPairGenerator {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Shake_192f() {
            super(SlhDsaParameterSet.SLH_DSA_SHAKE_192F);
        }
    }

    /**
     * SLH-DSA-SHAKE-256s 전용 키 쌍 생성기이다.
     */
    public static final class Shake_256s extends SlhDsaKeyPairGenerator {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Shake_256s() {
            super(SlhDsaParameterSet.SLH_DSA_SHAKE_256S);
        }
    }

    /**
     * SLH-DSA-SHAKE-256f 전용 키 쌍 생성기이다.
     */
    public static final class Shake_256f extends SlhDsaKeyPairGenerator {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Shake_256f() {
            super(SlhDsaParameterSet.SLH_DSA_SHAKE_256F);
        }
    }
}
