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
package org.duckdns.hjow.jqrl.key;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.lang.reflect.Field;
import java.security.PrivateKey;
import java.security.PublicKey;

import javax.crypto.SecretKey;
import javax.security.auth.Destroyable;

import org.duckdns.hjow.jqrl.util.Hex;
import org.junit.Test;

/**
 * {@link JqrlKey} 계열 클래스의 복사, 비교, 소거, 직렬화, 문자열 표현을 검증하는 테스트이다.
 */
public class JqrlKeyTest {

    /**
     * JUnit 이 테스트 인스턴스를 만들 때 사용하는 기본 생성자이다. 직접 호출하지 않는다.
     */
    public JqrlKeyTest() {
    }

    /**
     * 각 키 클래스가 자바 표준 인터페이스를 구현하고 속성을 그대로 돌려주는지 확인한다.
     */
    @Test
    public void implementsStandardInterfaces() {
        byte[] bytes = {1, 2, 3};
        JqrlPublicKey pub = new JqrlPublicKey("ML-KEM-768", "X.509", bytes);
        JqrlPrivateKey priv = new JqrlPrivateKey("ML-KEM-768", "PKCS#8", bytes);
        JqrlSecretKey sec = new JqrlSecretKey("AES-256-GCM", bytes);
        assertTrue(pub instanceof PublicKey);
        assertTrue(priv instanceof PrivateKey);
        assertTrue(priv instanceof Destroyable);
        assertTrue(sec instanceof SecretKey);
        assertTrue(sec instanceof Destroyable);
        assertEquals("ML-KEM-768", pub.getAlgorithm());
        assertEquals("X.509", pub.getFormat());
        assertEquals("PKCS#8", priv.getFormat());
        assertEquals("RAW", sec.getFormat());
        assertArrayEquals(bytes, pub.getEncoded());
    }

    /**
     * 생성할 때와 조회할 때 모두 배열을 복사해서, 바깥에서 배열을 바꿔도 키가 바뀌지 않는지 확인한다.
     */
    @Test
    public void encodedBytesAreCopied() {
        byte[] bytes = {1, 2, 3};
        JqrlPublicKey key = new JqrlPublicKey("X", "X.509", bytes);
        bytes[0] = 9;
        assertEquals(1, key.getEncoded()[0]);
        byte[] got = key.getEncoded();
        got[1] = 9;
        assertEquals(2, key.getEncoded()[1]);
    }

    /**
     * 잘못된 생성 인자를 거부하는지 확인한다.
     */
    @Test
    public void constructorRejectsBadArguments() {
        try {
            new JqrlPublicKey(null, "X.509", new byte[1]);
            fail("알고리즘이 null 이면 거부해야 한다");
        } catch (NullPointerException expected) {
            // 정상
        }
        try {
            new JqrlPublicKey("A", null, new byte[1]);
            fail("형식이 null 이면 거부해야 한다");
        } catch (NullPointerException expected) {
            // 정상
        }
        try {
            new JqrlPublicKey("A", "X.509", null);
            fail("인코딩이 null 이면 거부해야 한다");
        } catch (NullPointerException expected) {
            // 정상
        }
        try {
            new JqrlPublicKey("", "X.509", new byte[1]);
            fail("알고리즘이 비어 있으면 거부해야 한다");
        } catch (IllegalArgumentException expected) {
            // 정상
        }
        try {
            new JqrlPrivateKey("A", "", new byte[1]);
            fail("형식이 비어 있으면 거부해야 한다");
        } catch (IllegalArgumentException expected) {
            // 정상
        }
        try {
            new JqrlSecretKey("A", new byte[0]);
            fail("빈 대칭키는 거부해야 한다");
        } catch (IllegalArgumentException expected) {
            // 정상
        }
    }

    /**
     * 같음 비교와 해시 값이 알고리즘, 형식, 내용, 클래스를 모두 반영하는지 확인한다.
     */
    @Test
    public void equalsAndHashCode() {
        byte[] bytes = {1, 2, 3};
        JqrlPublicKey a = new JqrlPublicKey("A", "X.509", bytes);
        JqrlPublicKey same = new JqrlPublicKey("A", "X.509", bytes.clone());
        assertEquals(a, same);
        assertEquals(a.hashCode(), same.hashCode());
        assertFalse(a.equals(new JqrlPublicKey("B", "X.509", bytes)));
        assertFalse(a.equals(new JqrlPublicKey("A", "RAW", bytes)));
        assertFalse(a.equals(new JqrlPublicKey("A", "X.509", new byte[] {1, 2, 4})));
        assertFalse(a.equals(new JqrlPublicKey("A", "X.509", new byte[] {1, 2})));
        assertFalse(a.equals(new JqrlPrivateKey("A", "X.509", bytes)));
        assertFalse(a.equals(null));
        assertFalse(a.equals("A"));
        JqrlPrivateKey p1 = new JqrlPrivateKey("A", "PKCS#8", bytes);
        JqrlPrivateKey p2 = new JqrlPrivateKey("A", "PKCS#8", bytes);
        assertEquals(p1, p2);
        assertEquals(p1.hashCode(), p2.hashCode());
    }

    /**
     * 개인키의 해시 값이 키 내용에 의존하지 않는지 확인한다. (비밀 값이 해시를 통해 새지 않도록)
     */
    @Test
    public void privateKeyHashDoesNotDependOnSecret() {
        JqrlPrivateKey a = new JqrlPrivateKey("A", "PKCS#8", new byte[] {1, 2, 3});
        JqrlPrivateKey b = new JqrlPrivateKey("A", "PKCS#8", new byte[] {9, 9, 9});
        assertEquals(a.hashCode(), b.hashCode());
        JqrlSecretKey c = new JqrlSecretKey("A", new byte[] {1});
        JqrlSecretKey d = new JqrlSecretKey("A", new byte[] {2});
        assertEquals(c.hashCode(), d.hashCode());
        assertFalse(c.equals(d));
    }

    /**
     * 소거하면 보관 중이던 배열이 0 으로 지워지고, 조회가 거부되며, 상태가 바뀌는지 확인한다.
     *
     * @throws Exception 리플렉션으로 내부 배열을 읽지 못한 경우
     */
    @Test
    public void destroyWipesTheStoredBytes() throws Exception {
        JqrlPrivateKey key = new JqrlPrivateKey("A", "PKCS#8", new byte[] {1, 2, 3, 4});
        Field field = JqrlKey.class.getDeclaredField("encoded");
        field.setAccessible(true);
        byte[] internal = (byte[]) field.get(key);
        assertNotNull(internal);
        assertArrayEquals(new byte[] {1, 2, 3, 4}, internal);
        assertFalse(key.isDestroyed());
        key.destroy();
        assertTrue(key.isDestroyed());
        assertArrayEquals(new byte[4], internal);
        key.destroy();
        try {
            key.getEncoded();
            fail("소거된 키의 조회는 거부해야 한다");
        } catch (IllegalStateException expected) {
            // 정상
        }
    }

    /**
     * 대칭키의 소거를 확인하고, 소거된 키는 다른 키와 같지 않으며 문자열에 소거 상태가 표시되는지 확인한다.
     */
    @Test
    public void destroyedSecretKeyBehaves() {
        JqrlSecretKey key = new JqrlSecretKey("A", new byte[] {1, 2, 3});
        JqrlSecretKey twin = new JqrlSecretKey("A", new byte[] {1, 2, 3});
        assertEquals(key, twin);
        key.destroy();
        assertTrue(key.isDestroyed());
        assertFalse(key.equals(twin));
        assertFalse(twin.equals(key));
        assertTrue(key.equals(key));
        assertTrue(key.toString().indexOf("destroyed") >= 0);
        assertFalse(twin.isDestroyed());
    }

    /**
     * {@code toString} 이 키 내용을 출력하지 않는지 확인한다.
     */
    @Test
    public void toStringHidesKeyMaterial() {
        byte[] secret = {(byte) 0xDE, (byte) 0xAD, (byte) 0xBE, (byte) 0xEF};
        JqrlKey[] keys = {
            new JqrlPrivateKey("ML-DSA-65", "PKCS#8", secret),
            new JqrlSecretKey("AES-256-GCM", secret)
        };
        for (int i = 0; i < keys.length; i++) {
            String text = keys[i].toString();
            assertFalse(text.toLowerCase().indexOf("deadbeef") >= 0);
            assertTrue(text.indexOf("length=4") >= 0);
        }
        assertEquals("JqrlPublicKey[algorithm=ML-KEM-768, format=X.509, length=2]",
                new JqrlPublicKey("ML-KEM-768", "X.509", new byte[2]).toString());
    }

    /**
     * 공개키와 대칭키가 자바 직렬화를 거쳐 같은 객체로 복원되는지 확인한다.
     *
     * @throws Exception 직렬화에 실패한 경우
     */
    @Test
    public void serializationRoundTrip() throws Exception {
        JqrlPublicKey pub = new JqrlPublicKey("ML-KEM-768", "X.509", Hex.decode("00112233"));
        JqrlSecretKey sec = new JqrlSecretKey("AES-256-GCM", Hex.decode("aabbccdd"));
        assertEquals(pub, roundTrip(pub));
        assertEquals(sec, roundTrip(sec));
    }

    /**
     * 객체를 직렬화했다가 다시 읽어 복원한다.
     *
     * @param <T> 객체의 형식
     * @param original 직렬화할 객체
     * @return 복원한 객체
     * @throws Exception 직렬화나 복원에 실패한 경우
     */
    @SuppressWarnings("unchecked")
    private static <T> T roundTrip(T original) throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        ObjectOutputStream out = new ObjectOutputStream(bytes);
        out.writeObject(original);
        out.close();
        ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(bytes.toByteArray()));
        try {
            return (T) in.readObject();
        } finally {
            in.close();
        }
    }
}
