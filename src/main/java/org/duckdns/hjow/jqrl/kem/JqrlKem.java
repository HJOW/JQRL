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

import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.InvalidKeySpecException;

import javax.crypto.SecretKey;

import org.duckdns.hjow.jqrl.key.JqrlSecretKey;
import org.duckdns.hjow.jqrl.util.Bytes;
import org.duckdns.hjow.jqrl.util.Zeroizer;

/**
 * 키 캡슐화 메커니즘(KEM) API 이다. Java 21 의 {@code javax.crypto.KEM} 과 같은 모양이라서, 나중에 표준 API 로 옮기기 쉽다.
 * <p>
 * 보내는 쪽은 상대의 공개키로 {@link Encapsulator#encapsulate()} 를 불러 공유 비밀과 캡슐화 메시지를 얻고, 메시지를 상대에게 보낸다.
 * 받는 쪽은 자기 개인키로 {@link Decapsulator#decapsulate(byte[])} 를 불러 같은 공유 비밀을 얻는다.
 * </p>
 * <pre>
 * JqrlKem kem = JqrlKem.getInstance("ML-KEM-768");
 * JqrlKem.Encapsulated e = kem.newEncapsulator(publicKey).encapsulate();
 * byte[] secret1 = e.key().getEncoded();                       // 보내는 쪽의 공유 비밀 (32바이트)
 * byte[] message = e.encapsulation();                          // 상대에게 보낼 메시지
 *
 * SecretKey k = kem.newDecapsulator(privateKey).decapsulate(message);   // 받는 쪽
 * </pre>
 * <p>
 * 알고리즘 이름은 {@code "ML-KEM"}(공개키나 개인키가 가진 파라미터 셋을 따른다), {@code "ML-KEM-512"}, {@code "ML-KEM-768"},
 * {@code "ML-KEM-1024"}(해당 셋의 키만 받는다)이다. 키는 JQRL 의 키 객체이거나, X.509 / PKCS#8 인코딩을 가진 다른 구현의 ML-KEM 키이다.
 * 공유 비밀을 그대로 대칭 키로 쓰지 말고 {@code Hkdf} 같은 KDF 를 거쳐 쓴다.
 * </p>
 */
public final class JqrlKem {

    /**
     * 공유 비밀 키 객체에 붙이는 알고리즘 이름이다. (JDK 의 {@code KEM} 과 같다.)
     */
    private static final String SECRET_ALGORITHM = "Generic";

    /**
     * 이 객체가 받아들이는 파라미터 셋이다. {@code null} 이면 키가 가진 셋을 따른다.
     */
    private final MlKemParameterSet fixed;

    /**
     * 요청받은 알고리즘 이름이다.
     */
    private final String algorithm;

    /**
     * KEM 객체를 만든다.
     *
     * @param algorithm 알고리즘 이름
     * @param fixed 파라미터 셋 ({@code null} 가능)
     */
    private JqrlKem(String algorithm, MlKemParameterSet fixed) {
        this.algorithm = algorithm;
        this.fixed = fixed;
    }

    /**
     * 알고리즘 이름으로 KEM 객체를 만든다.
     *
     * @param algorithm {@code "ML-KEM"}, {@code "ML-KEM-512"}, {@code "ML-KEM-768"}, {@code "ML-KEM-1024"} (대소문자와 {@code -} 무시)
     * @return KEM 객체
     * @throws NoSuchAlgorithmException 지원하지 않는 이름인 경우
     */
    public static JqrlKem getInstance(String algorithm) throws NoSuchAlgorithmException {
        if (algorithm == null) {
            throw new NoSuchAlgorithmException("알고리즘 이름이 null 이다.");
        }
        if ("MLKEM".equals(algorithm.toUpperCase(java.util.Locale.ENGLISH).replace("-", "").replace("_", ""))) {
            return new JqrlKem(algorithm, null);
        }
        MlKemParameterSet set = MlKemParameterSet.find(algorithm);
        if (set == null) {
            throw new NoSuchAlgorithmException("지원하지 않는 KEM 알고리즘이다 : " + algorithm);
        }
        return new JqrlKem(algorithm, set);
    }

    /**
     * 알고리즘 이름을 알려 준다.
     *
     * @return {@link #getInstance(String)} 에 준 이름
     */
    public String getAlgorithm() {
        return algorithm;
    }

    /**
     * 캡슐화 객체를 만든다.
     *
     * @param publicKey 상대의 공개키
     * @return 캡슐화 객체
     * @throws InvalidKeyException 키가 ML-KEM 공개키가 아니거나 파라미터 셋이 맞지 않는 경우
     */
    public Encapsulator newEncapsulator(PublicKey publicKey) throws InvalidKeyException {
        return newEncapsulator(publicKey, null);
    }

    /**
     * 난수 발생기를 지정해 캡슐화 객체를 만든다.
     *
     * @param publicKey 상대의 공개키
     * @param random 난수 발생기. {@code null} 이면 새 {@link SecureRandom} 을 쓴다.
     * @return 캡슐화 객체
     * @throws InvalidKeyException 키가 ML-KEM 공개키가 아니거나 파라미터 셋이 맞지 않는 경우
     */
    public Encapsulator newEncapsulator(PublicKey publicKey, SecureRandom random) throws InvalidKeyException {
        MlKemPublicKey key = toPublic(publicKey);
        checkSet(key.getParameterSet());
        return new Encapsulator(key, random);
    }

    /**
     * 역캡슐화 객체를 만든다.
     *
     * @param privateKey 자기 개인키
     * @return 역캡슐화 객체
     * @throws InvalidKeyException 키가 ML-KEM 개인키가 아니거나 파라미터 셋이 맞지 않는 경우
     */
    public Decapsulator newDecapsulator(PrivateKey privateKey) throws InvalidKeyException {
        MlKemPrivateKey key = toPrivate(privateKey);
        checkSet(key.getParameterSet());
        return new Decapsulator(key);
    }

    /**
     * 요청한 파라미터 셋과 키의 셋이 같은지 확인한다.
     *
     * @param set 키의 파라미터 셋
     * @throws InvalidKeyException 다른 경우
     */
    private void checkSet(MlKemParameterSet set) throws InvalidKeyException {
        if (fixed != null && fixed != set) {
            throw new InvalidKeyException(algorithm + " 에는 " + fixed.getName() + " 키를 써야 한다 : " + set.getName());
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
        if (key == null) {
            throw new InvalidKeyException("공개키가 null 이다.");
        }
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
            InvalidKeyException wrapped = new InvalidKeyException("ML-KEM 공개키가 아니다 : " + e.getMessage());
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
        if (key == null) {
            throw new InvalidKeyException("개인키가 null 이다.");
        }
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
            InvalidKeyException wrapped = new InvalidKeyException("ML-KEM 개인키가 아니다 : " + e.getMessage());
            wrapped.initCause(e);
            throw wrapped;
        } finally {
            Zeroizer.wipe(encoded);
        }
    }

    /**
     * 캡슐화 결과이다. 공유 비밀 키와 상대에게 보낼 캡슐화 메시지를 담는다.
     */
    public static final class Encapsulated {

        /**
         * 공유 비밀 키이다.
         */
        private final SecretKey key;

        /**
         * 캡슐화 메시지이다.
         */
        private final byte[] encapsulation;

        /**
         * 결과 객체를 만든다.
         *
         * @param key 공유 비밀 키
         * @param encapsulation 캡슐화 메시지 (복사해서 보관한다)
         */
        Encapsulated(SecretKey key, byte[] encapsulation) {
            this.key = key;
            this.encapsulation = encapsulation.clone();
        }

        /**
         * 공유 비밀 키를 알려 준다.
         *
         * @return 공유 비밀 키
         */
        public SecretKey key() {
            return key;
        }

        /**
         * 상대에게 보낼 캡슐화 메시지를 알려 준다.
         *
         * @return 캡슐화 메시지의 복사본
         */
        public byte[] encapsulation() {
            return encapsulation.clone();
        }

        /**
         * 추가 파라미터를 알려 준다. ML-KEM 에는 없다.
         *
         * @return 항상 {@code null}
         */
        public byte[] params() {
            return null;
        }
    }

    /**
     * 캡슐화 객체이다. 한 공개키로 여러 번 캡슐화할 수 있다. 호출마다 새 공유 비밀이 나온다.
     */
    public static final class Encapsulator {

        /**
         * 상대의 공개키이다.
         */
        private final MlKemPublicKey key;

        /**
         * 난수 발생기이다.
         */
        private final SecureRandom random;

        /**
         * 캡슐화 객체를 만든다.
         *
         * @param key 공개키
         * @param random 난수 발생기 ({@code null} 이면 새로 만든다)
         */
        Encapsulator(MlKemPublicKey key, SecureRandom random) {
            this.key = key;
            this.random = random == null ? new SecureRandom() : random;
        }

        /**
         * 공유 비밀 전체(32바이트)로 캡슐화한다.
         *
         * @return 공유 비밀과 캡슐화 메시지
         */
        public Encapsulated encapsulate() {
            return encapsulate(0, secretSize(), SECRET_ALGORITHM);
        }

        /**
         * 공유 비밀의 일부를 키로 삼아 캡슐화한다.
         *
         * @param from 공유 비밀에서 키로 쓸 구간의 시작 (포함)
         * @param to 구간의 끝 (미포함)
         * @param algorithm 돌려줄 키 객체의 알고리즘 이름
         * @return 공유 비밀의 해당 구간과 캡슐화 메시지
         * @throws IndexOutOfBoundsException 구간이 {@code [0, 32]} 를 벗어나거나 비어 있는 경우
         * @throws NullPointerException 알고리즘 이름이 {@code null} 인 경우
         */
        public Encapsulated encapsulate(int from, int to, String algorithm) {
            if (algorithm == null) {
                throw new NullPointerException("알고리즘 이름이 null 이다.");
            }
            if (from < 0 || from >= to || to > secretSize()) {
                throw new IndexOutOfBoundsException("구간이 올바르지 않다 : [" + from + ", " + to + ")");
            }
            byte[][] result = MlKem.encapsulate(key.getParameterSet(), key.getRawKey(), random);
            try {
                SecretKey secret = new JqrlSecretKey(algorithm, Bytes.slice(result[0], from, to - from));
                return new Encapsulated(secret, result[1]);
            } finally {
                Zeroizer.wipe(result[0]);
            }
        }

        /**
         * 공유 비밀의 길이를 알려 준다.
         *
         * @return 32
         */
        public int secretSize() {
            return MlKemParameterSet.SHARED_SECRET_LENGTH;
        }

        /**
         * 캡슐화 메시지의 길이를 알려 준다.
         *
         * @return 파라미터 셋의 암호문 길이(바이트)
         */
        public int encapsulationSize() {
            return key.getParameterSet().getCiphertextLength();
        }
    }

    /**
     * 역캡슐화 객체이다. 여러 메시지를 역캡슐화할 수 있다.
     */
    public static final class Decapsulator {

        /**
         * 자기 개인키이다.
         */
        private final MlKemPrivateKey key;

        /**
         * 역캡슐화 객체를 만든다.
         *
         * @param key 개인키
         */
        Decapsulator(MlKemPrivateKey key) {
            this.key = key;
        }

        /**
         * 공유 비밀 전체(32바이트)를 복원한다.
         *
         * @param encapsulation 상대가 보낸 캡슐화 메시지
         * @return 공유 비밀 키
         * @throws DecapsulateException 메시지 길이가 맞지 않는 경우
         */
        public SecretKey decapsulate(byte[] encapsulation) throws DecapsulateException {
            return decapsulate(encapsulation, 0, secretSize(), SECRET_ALGORITHM);
        }

        /**
         * 공유 비밀의 일부를 키로 삼아 복원한다.
         *
         * @param encapsulation 상대가 보낸 캡슐화 메시지
         * @param from 구간의 시작 (포함)
         * @param to 구간의 끝 (미포함)
         * @param algorithm 돌려줄 키 객체의 알고리즘 이름
         * @return 공유 비밀의 해당 구간
         * @throws DecapsulateException 메시지 길이가 맞지 않는 경우
         * @throws IndexOutOfBoundsException 구간이 {@code [0, 32]} 를 벗어나거나 비어 있는 경우
         * @throws NullPointerException 인자가 {@code null} 인 경우
         */
        public SecretKey decapsulate(byte[] encapsulation, int from, int to, String algorithm)
                throws DecapsulateException {
            if (encapsulation == null || algorithm == null) {
                throw new NullPointerException("인자가 null 이다.");
            }
            if (from < 0 || from >= to || to > secretSize()) {
                throw new IndexOutOfBoundsException("구간이 올바르지 않다 : [" + from + ", " + to + ")");
            }
            if (encapsulation.length != encapsulationSize()) {
                throw new DecapsulateException("캡슐화 메시지는 " + encapsulationSize() + "바이트여야 한다 : " + encapsulation.length);
            }
            byte[] dk = key.getDecapsulationKey();
            byte[] secret = null;
            try {
                secret = MlKem.decapsulate(key.getParameterSet(), dk, encapsulation);
                return new JqrlSecretKey(algorithm, Bytes.slice(secret, from, to - from));
            } finally {
                Zeroizer.wipe(dk);
                Zeroizer.wipe(secret);
            }
        }

        /**
         * 공유 비밀의 길이를 알려 준다.
         *
         * @return 32
         */
        public int secretSize() {
            return MlKemParameterSet.SHARED_SECRET_LENGTH;
        }

        /**
         * 캡슐화 메시지의 길이를 알려 준다.
         *
         * @return 파라미터 셋의 암호문 길이(바이트)
         */
        public int encapsulationSize() {
            return key.getParameterSet().getCiphertextLength();
        }
    }
}
