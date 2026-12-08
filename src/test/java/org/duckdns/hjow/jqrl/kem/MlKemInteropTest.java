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

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeNoException;

import java.lang.reflect.Method;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

import javax.crypto.SecretKey;

import org.duckdns.hjow.jqrl.provider.JqrlProvider;
import org.junit.Test;

/**
 * JDK 24 이상에 내장된 ML-KEM 과 서로 키 인코딩, 캡슐화, 역캡슐화가 호환되는지 확인하는 상호운용성 테스트이다.
 * 내장 ML-KEM 이 없는 JDK 에서는 건너뛴다. 자바 6 으로 컴파일해야 하므로 JDK 의 {@code javax.crypto.KEM} 은 리플렉션으로 쓴다.
 */
public class MlKemInteropTest {

    /**
     * 비교할 파라미터 셋 이름이다.
     */
    private static final String[] NAMES = {"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"};

    /**
     * JUnit 이 테스트 인스턴스를 만들 때 사용하는 기본 생성자이다. 직접 호출하지 않는다.
     */
    public MlKemInteropTest() {
    }

    /**
     * 객체의 메소드를 리플렉션으로 부른다.
     *
     * @param target 대상 객체
     * @param name 메소드 이름
     * @param types 인자 타입
     * @param args 인자
     * @return 반환값
     * @throws Exception 호출에 실패한 경우
     */
    private static Object call(Object target, String name, Class<?>[] types, Object... args) throws Exception {
        Method method = target.getClass().getMethod(name, types);
        return method.invoke(target, args);
    }

    /**
     * JDK 의 {@code KEM} 객체를 얻는다. 없으면 테스트를 건너뛴다.
     *
     * @param name 알고리즘 이름
     * @return {@code javax.crypto.KEM} 객체
     */
    private static Object jdkKem(String name) {
        try {
            Class<?> kemClass = Class.forName("javax.crypto.KEM");
            Object kem = kemClass.getMethod("getInstance", String.class).invoke(null, name);
            KeyPairGenerator.getInstance(name);
            return kem;
        } catch (Exception e) {
            assumeNoException("이 JDK 에는 내장 ML-KEM 이 없다.", e);
            return null;
        }
    }

    /**
     * JDK 의 키 쌍과 JQRL 이 서로의 키 인코딩을 읽을 수 있는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void keyEncodingsAreCompatible() throws Exception {
        for (int i = 0; i < NAMES.length; i++) {
            jdkKem(NAMES[i]);
            KeyPair jdk = KeyPairGenerator.getInstance(NAMES[i]).generateKeyPair();
            MlKemPublicKey pub = MlKemPublicKey.decode(jdk.getPublic().getEncoded());
            assertEquals(NAMES[i], pub.getAlgorithm());
            assertArrayEquals(NAMES[i] + " 공개키 재인코딩", jdk.getPublic().getEncoded(), pub.getEncoded());
            MlKemPrivateKey priv = MlKemPrivateKey.decode(jdk.getPrivate().getEncoded());
            assertEquals(pub, priv.derivePublicKey());
            assertArrayEquals(NAMES[i] + " 개인키 재인코딩", jdk.getPrivate().getEncoded(), priv.getEncoded());

            KeyPair mine = KeyPairGenerator.getInstance(NAMES[i], new JqrlProvider()).generateKeyPair();
            KeyFactory jdkFactory = KeyFactory.getInstance(NAMES[i]);
            PublicKey jdkPub = jdkFactory.generatePublic(new X509EncodedKeySpec(mine.getPublic().getEncoded()));
            assertArrayEquals(mine.getPublic().getEncoded(), jdkPub.getEncoded());
            PrivateKey jdkPriv = jdkFactory.generatePrivate(new PKCS8EncodedKeySpec(mine.getPrivate().getEncoded()));
            assertTrue(jdkPriv.getAlgorithm().startsWith("ML-KEM"));
            assertArrayEquals(mine.getPrivate().getEncoded(), jdkPriv.getEncoded());
        }
    }

    /**
     * JQRL 이 캡슐화한 것을 JDK 가 역캡슐화하고, 반대 방향도 같은 공유 비밀을 얻는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void encapsulationsAreCompatible() throws Exception {
        for (int i = 0; i < NAMES.length; i++) {
            Object kem = jdkKem(NAMES[i]);
            Class<?> publicKeyType = PublicKey.class;
            Class<?> privateKeyType = PrivateKey.class;

            // JQRL 캡슐화 -> JDK 역캡슐화
            KeyPair jdk = KeyPairGenerator.getInstance(NAMES[i]).generateKeyPair();
            JqrlKem.Encapsulated mine = JqrlKem.getInstance(NAMES[i]).newEncapsulator(jdk.getPublic()).encapsulate();
            Object decapsulator = call(kem, "newDecapsulator", new Class<?>[] {privateKeyType}, jdk.getPrivate());
            SecretKey jdkSecret = (SecretKey) call(decapsulator, "decapsulate", new Class<?>[] {byte[].class},
                    (Object) mine.encapsulation());
            assertArrayEquals(NAMES[i] + " JQRL -> JDK", mine.key().getEncoded(), jdkSecret.getEncoded());

            // JDK 캡슐화 -> JQRL 역캡슐화
            KeyPair jqrl = KeyPairGenerator.getInstance(NAMES[i], new JqrlProvider()).generateKeyPair();
            PublicKey asJdkPublic = KeyFactory.getInstance(NAMES[i])
                    .generatePublic(new X509EncodedKeySpec(jqrl.getPublic().getEncoded()));
            Object encapsulator = call(kem, "newEncapsulator", new Class<?>[] {publicKeyType}, asJdkPublic);
            Object encapsulated = call(encapsulator, "encapsulate", new Class<?>[0]);
            byte[] message = (byte[]) call(encapsulated, "encapsulation", new Class<?>[0]);
            SecretKey jdkKey = (SecretKey) call(encapsulated, "key", new Class<?>[0]);
            SecretKey jqrlKey = JqrlKem.getInstance(NAMES[i]).newDecapsulator(jqrl.getPrivate()).decapsulate(message);
            assertArrayEquals(NAMES[i] + " JDK -> JQRL", jdkKey.getEncoded(), jqrlKey.getEncoded());
        }
    }
}
