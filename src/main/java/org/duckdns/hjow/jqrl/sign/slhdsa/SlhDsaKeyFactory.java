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

import java.security.InvalidKeyException;
import java.security.Key;
import java.security.KeyFactorySpi;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.KeySpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

import org.duckdns.hjow.jqrl.util.Zeroizer;

/**
 * SLH-DSA 키 팩토리의 {@code KeyFactory} SPI 이다. X.509(공개키)와 PKCS#8(개인키) 인코딩과 키 객체를 서로 바꾼다.
 * JQRL Provider 에 {@code SLH-DSA}(모든 셋)와 12종의 셋 이름(해당 셋만)으로 등록되어 있다.
 * <pre>
 * KeyFactory kf = KeyFactory.getInstance("SLH-DSA", "JQRL");
 * PublicKey pub = kf.generatePublic(new X509EncodedKeySpec(x509));
 * PrivateKey priv = kf.generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
 * </pre>
 */
public class SlhDsaKeyFactory extends KeyFactorySpi {

    /**
     * 이 팩토리가 받아들이는 파라미터 셋이다. {@code null} 이면 모든 셋을 받는다.
     */
    private final SlhDsaParameterSet fixed;

    /**
     * 팩토리를 만든다.
     *
     * @param fixed 받아들일 파라미터 셋. {@code null} 이면 모든 셋이다.
     */
    protected SlhDsaKeyFactory(SlhDsaParameterSet fixed) {
        this.fixed = fixed;
    }

    /**
     * X.509 인코딩에서 공개키를 만든다.
     *
     * @param keySpec {@link X509EncodedKeySpec}
     * @return {@link SlhDsaPublicKey}
     * @throws InvalidKeySpecException 명세 종류나 내용이 올바르지 않은 경우
     */
    @Override
    protected PublicKey engineGeneratePublic(KeySpec keySpec) throws InvalidKeySpecException {
        if (!(keySpec instanceof X509EncodedKeySpec)) {
            throw new InvalidKeySpecException("X509EncodedKeySpec 만 지원한다.");
        }
        SlhDsaPublicKey key = SlhDsaPublicKey.decode(((X509EncodedKeySpec) keySpec).getEncoded());
        checkFixed(key.getParameterSet());
        return key;
    }

    /**
     * PKCS#8 인코딩에서 개인키를 만든다.
     *
     * @param keySpec {@link PKCS8EncodedKeySpec}
     * @return {@link SlhDsaPrivateKey}
     * @throws InvalidKeySpecException 명세 종류나 내용이 올바르지 않은 경우
     */
    @Override
    protected PrivateKey engineGeneratePrivate(KeySpec keySpec) throws InvalidKeySpecException {
        if (!(keySpec instanceof PKCS8EncodedKeySpec)) {
            throw new InvalidKeySpecException("PKCS8EncodedKeySpec 만 지원한다.");
        }
        byte[] encoded = ((PKCS8EncodedKeySpec) keySpec).getEncoded();
        try {
            SlhDsaPrivateKey key = SlhDsaPrivateKey.decode(encoded);
            checkFixed(key.getParameterSet());
            return key;
        } finally {
            Zeroizer.wipe(encoded);
        }
    }

    /**
     * 키를 인코딩 명세로 바꾼다.
     *
     * @param <T> 명세 종류
     * @param key 키
     * @param keySpec 원하는 명세 클래스 ({@link X509EncodedKeySpec} 또는 {@link PKCS8EncodedKeySpec})
     * @return 명세
     * @throws InvalidKeySpecException 지원하지 않는 명세이거나 키 종류와 맞지 않는 경우
     */
    @Override
    protected <T extends KeySpec> T engineGetKeySpec(Key key, Class<T> keySpec) throws InvalidKeySpecException {
        try {
            Key mine = engineTranslateKey(key);
            byte[] encoded = mine.getEncoded();
            if (mine instanceof SlhDsaPublicKey && keySpec.isAssignableFrom(X509EncodedKeySpec.class)) {
                return keySpec.cast(new X509EncodedKeySpec(encoded));
            }
            if (mine instanceof SlhDsaPrivateKey && keySpec.isAssignableFrom(PKCS8EncodedKeySpec.class)) {
                try {
                    return keySpec.cast(new PKCS8EncodedKeySpec(encoded));
                } finally {
                    Zeroizer.wipe(encoded);
                }
            }
        } catch (InvalidKeyException e) {
            InvalidKeySpecException wrapped = new InvalidKeySpecException("변환할 수 없는 키이다.");
            wrapped.initCause(e);
            throw wrapped;
        }
        throw new InvalidKeySpecException("지원하지 않는 명세이다 : " + keySpec.getName());
    }

    /**
     * 다른 구현의 SLH-DSA 키를 이 구현의 키로 바꾼다. 인코딩(X.509 또는 PKCS#8)을 읽어서 다시 만든다.
     *
     * @param key 바꿀 키
     * @return 이 구현의 키
     * @throws InvalidKeyException 키를 바꿀 수 없는 경우
     */
    @Override
    protected Key engineTranslateKey(Key key) throws InvalidKeyException {
        if (key == null) {
            throw new InvalidKeyException("키가 null 이다.");
        }
        try {
            if (key instanceof SlhDsaPublicKey || key instanceof SlhDsaPrivateKey) {
                SlhDsaParameterSet set = key instanceof SlhDsaPublicKey ? ((SlhDsaPublicKey) key).getParameterSet()
                        : ((SlhDsaPrivateKey) key).getParameterSet();
                checkFixed(set);
                return key;
            }
            byte[] encoded = key.getEncoded();
            if (encoded == null) {
                throw new InvalidKeyException("인코딩을 꺼낼 수 없는 키이다.");
            }
            try {
                if (key instanceof PublicKey && "X.509".equalsIgnoreCase(key.getFormat())) {
                    return engineGeneratePublic(new X509EncodedKeySpec(encoded));
                }
                if (key instanceof PrivateKey && "PKCS#8".equalsIgnoreCase(key.getFormat())) {
                    return engineGeneratePrivate(new PKCS8EncodedKeySpec(encoded));
                }
            } finally {
                Zeroizer.wipe(encoded);
            }
        } catch (InvalidKeySpecException e) {
            InvalidKeyException wrapped = new InvalidKeyException("SLH-DSA 키로 바꿀 수 없다 : " + e.getMessage());
            wrapped.initCause(e);
            throw wrapped;
        }
        throw new InvalidKeyException("지원하지 않는 키 형식이다.");
    }

    /**
     * 고정된 파라미터 셋과 같은지 확인한다.
     *
     * @param set 확인할 셋
     * @throws InvalidKeySpecException 고정된 셋과 다른 경우
     */
    private void checkFixed(SlhDsaParameterSet set) throws InvalidKeySpecException {
        if (fixed != null && fixed != set) {
            throw new InvalidKeySpecException("이 팩토리는 " + fixed.getName() + " 만 받는다 : " + set.getName());
        }
    }

    /**
     * 범용 팩토리 ({@code SLH-DSA}) 이다. 모든 파라미터 셋을 받는다.
     */
    public static final class Default extends SlhDsaKeyFactory {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Default() {
            super(null);
        }
    }

    /**
     * SLH-DSA-SHA2-128s 전용 키 팩토리이다.
     */
    public static final class Sha2_128s extends SlhDsaKeyFactory {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Sha2_128s() {
            super(SlhDsaParameterSet.SLH_DSA_SHA2_128S);
        }
    }

    /**
     * SLH-DSA-SHA2-128f 전용 키 팩토리이다.
     */
    public static final class Sha2_128f extends SlhDsaKeyFactory {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Sha2_128f() {
            super(SlhDsaParameterSet.SLH_DSA_SHA2_128F);
        }
    }

    /**
     * SLH-DSA-SHA2-192s 전용 키 팩토리이다.
     */
    public static final class Sha2_192s extends SlhDsaKeyFactory {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Sha2_192s() {
            super(SlhDsaParameterSet.SLH_DSA_SHA2_192S);
        }
    }

    /**
     * SLH-DSA-SHA2-192f 전용 키 팩토리이다.
     */
    public static final class Sha2_192f extends SlhDsaKeyFactory {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Sha2_192f() {
            super(SlhDsaParameterSet.SLH_DSA_SHA2_192F);
        }
    }

    /**
     * SLH-DSA-SHA2-256s 전용 키 팩토리이다.
     */
    public static final class Sha2_256s extends SlhDsaKeyFactory {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Sha2_256s() {
            super(SlhDsaParameterSet.SLH_DSA_SHA2_256S);
        }
    }

    /**
     * SLH-DSA-SHA2-256f 전용 키 팩토리이다.
     */
    public static final class Sha2_256f extends SlhDsaKeyFactory {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Sha2_256f() {
            super(SlhDsaParameterSet.SLH_DSA_SHA2_256F);
        }
    }

    /**
     * SLH-DSA-SHAKE-128s 전용 키 팩토리이다.
     */
    public static final class Shake_128s extends SlhDsaKeyFactory {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Shake_128s() {
            super(SlhDsaParameterSet.SLH_DSA_SHAKE_128S);
        }
    }

    /**
     * SLH-DSA-SHAKE-128f 전용 키 팩토리이다.
     */
    public static final class Shake_128f extends SlhDsaKeyFactory {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Shake_128f() {
            super(SlhDsaParameterSet.SLH_DSA_SHAKE_128F);
        }
    }

    /**
     * SLH-DSA-SHAKE-192s 전용 키 팩토리이다.
     */
    public static final class Shake_192s extends SlhDsaKeyFactory {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Shake_192s() {
            super(SlhDsaParameterSet.SLH_DSA_SHAKE_192S);
        }
    }

    /**
     * SLH-DSA-SHAKE-192f 전용 키 팩토리이다.
     */
    public static final class Shake_192f extends SlhDsaKeyFactory {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Shake_192f() {
            super(SlhDsaParameterSet.SLH_DSA_SHAKE_192F);
        }
    }

    /**
     * SLH-DSA-SHAKE-256s 전용 키 팩토리이다.
     */
    public static final class Shake_256s extends SlhDsaKeyFactory {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Shake_256s() {
            super(SlhDsaParameterSet.SLH_DSA_SHAKE_256S);
        }
    }

    /**
     * SLH-DSA-SHAKE-256f 전용 키 팩토리이다.
     */
    public static final class Shake_256f extends SlhDsaKeyFactory {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public Shake_256f() {
            super(SlhDsaParameterSet.SLH_DSA_SHAKE_256F);
        }
    }
}
