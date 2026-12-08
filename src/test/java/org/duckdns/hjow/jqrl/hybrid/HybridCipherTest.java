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
package org.duckdns.hjow.jqrl.hybrid;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.junit.Assume.assumeNoException;

import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;

import org.duckdns.hjow.jqrl.cipher.JqrlCipher;
import org.duckdns.hjow.jqrl.key.JqrlSecretKey;
import org.duckdns.hjow.jqrl.provider.JqrlProvider;
import org.duckdns.hjow.jqrl.spec.AeadParameterSpec;
import org.duckdns.hjow.jqrl.symmetric.SymmetricKeys;
import org.junit.Test;

/**
 * 하이브리드 암호화를 {@code Cipher} 와 같은 방식({@link JqrlCipher}, JQRL Provider 의 {@code Cipher})으로 쓰는 경로를 검증하는 테스트이다.
 */
public class HybridCipherTest {

    /**
     * JUnit 이 테스트 인스턴스를 만들 때 사용하는 기본 생성자이다. 직접 호출하지 않는다.
     */
    public HybridCipherTest() {
    }

    /**
     * 파라미터 셋 이름으로 키 쌍을 만든다.
     *
     * @param name 파라미터 셋 이름
     * @return 키 쌍
     * @throws Exception 만들지 못한 경우
     */
    private static KeyPair pair(String name) throws Exception {
        return KeyPairGenerator.getInstance(name, new JqrlProvider()).generateKeyPair();
    }

    /**
     * 이름이 서로 다른 변환 이름 형태로 모두 같은 동작을 하고, 같은 객체로 여러 메시지를 이어서 암호화할 수 있는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void jqrlCipherRoundTrip() throws Exception {
        KeyPair pair = pair("ML-KEM-768");
        String[] names = {"ML-KEM-768/AES-256-GCM", "ml_kem_768/aes-256-gcm/nopadding", "ML-KEM/AES-256-GCM",
            "ML-KEM-768/ChaCha20-Poly1305", "ML-KEM/ChaCha20-Poly1305/NoPadding"};
        for (int i = 0; i < names.length; i++) {
            JqrlCipher enc = JqrlCipher.getInstance(names[i]);
            enc.init(JqrlCipher.ENCRYPT_MODE, pair.getPublic());
            assertNull(enc.getIV());
            assertEquals(0, enc.getBlockSize());
            byte[] data = SymmetricKeys.randomBytes(300, null);
            enc.updateAAD(new byte[] {1, 2, 3});
            enc.update(data, 0, 100);
            assertEquals(300 + 4 + 1088 + 16, enc.getOutputSize(200));
            byte[] message1 = enc.doFinal(data, 100, 200);
            enc.updateAAD(new byte[] {1, 2, 3});
            byte[] message2 = enc.doFinal(data);
            assertTrue(names[i], !java.util.Arrays.equals(message1, message2));

            JqrlCipher dec = JqrlCipher.getInstance(names[i]);
            dec.init(JqrlCipher.DECRYPT_MODE, pair.getPrivate());
            dec.updateAAD(new byte[] {1, 2, 3});
            assertArrayEquals(names[i], data, dec.doFinal(message1));
            dec.updateAAD(new byte[] {1, 2, 3});
            assertArrayEquals(names[i], data, dec.doFinal(message2));
            dec.updateAAD(new byte[] {9});
            try {
                dec.doFinal(message2);
                fail("추가 인증 데이터가 다르면 거부해야 한다.");
            } catch (BadPaddingException expected) {
                assertTrue(true);
            }
        }
    }

    /**
     * 키 종류, 파라미터 셋, 파라미터 명세가 잘못되면 거부하는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void rejectsWrongKeysAndParameters() throws Exception {
        KeyPair p768 = pair("ML-KEM-768");
        KeyPair p512 = pair("ML-KEM-512");
        JqrlCipher cipher = JqrlCipher.getInstance("ML-KEM-768/AES-256-GCM");
        try {
            cipher.init(JqrlCipher.ENCRYPT_MODE, p512.getPublic());
            fail("다른 파라미터 셋의 키는 거부해야 한다.");
        } catch (InvalidKeyException expected) {
            assertTrue(true);
        }
        try {
            cipher.init(JqrlCipher.ENCRYPT_MODE, p768.getPrivate());
            fail("암호화에 개인키는 쓸 수 없다.");
        } catch (InvalidKeyException expected) {
            assertTrue(true);
        }
        try {
            cipher.init(JqrlCipher.DECRYPT_MODE, p768.getPublic());
            fail("복호화에 공개키는 쓸 수 없다.");
        } catch (InvalidKeyException expected) {
            assertTrue(true);
        }
        try {
            cipher.init(JqrlCipher.ENCRYPT_MODE, SymmetricKeys.generateAesKey(null));
            fail("대칭키는 쓸 수 없다.");
        } catch (InvalidKeyException expected) {
            assertTrue(true);
        }
        try {
            cipher.init(JqrlCipher.ENCRYPT_MODE, p768.getPublic(), new AeadParameterSpec(new byte[12], 128));
            fail("파라미터는 받지 않는다.");
        } catch (InvalidAlgorithmParameterException expected) {
            assertTrue(true);
        }
        try {
            JqrlCipher.getInstance("ML-KEM-768/AES-128-GCM");
            fail("지원하지 않는 AEAD 는 거부해야 한다.");
        } catch (NoSuchAlgorithmException expected) {
            assertTrue(true);
        }
        try {
            JqrlCipher.getInstance("ML-KEM-2048/AES-256-GCM");
            fail("지원하지 않는 KEM 은 거부해야 한다.");
        } catch (NoSuchAlgorithmException expected) {
            assertTrue(true);
        }
        try {
            cipher.doFinal(new byte[1]);
            fail("초기화 전에는 쓸 수 없다.");
        } catch (IllegalStateException expected) {
            assertTrue(true);
        }
    }

    /**
     * 비밀키를 공개키로 감싸서 보내고 개인키로 푸는 동작을 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void wrapAndUnwrapSecretKey() throws Exception {
        KeyPair pair = pair("ML-KEM-1024");
        JqrlSecretKey secret = SymmetricKeys.generateAesKey(null);
        JqrlCipher wrapper = JqrlCipher.getInstance("ML-KEM-1024/ChaCha20-Poly1305");
        wrapper.init(JqrlCipher.WRAP_MODE, pair.getPublic());
        byte[] wrapped = wrapper.wrap(secret);
        assertEquals(32 + 4 + 1568 + 16, wrapped.length);
        JqrlCipher unwrapper = JqrlCipher.getInstance("ML-KEM-1024/ChaCha20-Poly1305");
        unwrapper.init(JqrlCipher.UNWRAP_MODE, pair.getPrivate());
        Key restored = unwrapper.unwrap(wrapped, "AES", JqrlCipher.SECRET_KEY);
        assertEquals("AES", restored.getAlgorithm());
        assertArrayEquals(secret.getEncoded(), restored.getEncoded());
    }

    /**
     * JQRL Provider 를 거친 {@code Cipher} 로 하이브리드 암호화가 동작하는지 확인한다. 서명 검사를 하는 JVM 에서는 건너뛴다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void throughProvider() throws Exception {
        Provider provider = new JqrlProvider();
        KeyPair pair = pair("ML-KEM-768");
        Cipher enc;
        try {
            enc = Cipher.getInstance("ML-KEM-768/AES-256-GCM/NoPadding", provider);
        } catch (Exception e) {
            assumeNoException("이 JVM 은 서명되지 않은 Provider 의 Cipher 를 거부한다 : " + e, e);
            return;
        }
        assertSame(provider, enc.getProvider());
        enc.init(Cipher.ENCRYPT_MODE, pair.getPublic());
        byte[] data = SymmetricKeys.randomBytes(77, null);
        byte[] message = enc.doFinal(data);
        Cipher dec = Cipher.getInstance("ML-KEM/AES-256-GCM/NoPadding", provider);
        dec.init(Cipher.DECRYPT_MODE, pair.getPrivate());
        assertArrayEquals(data, dec.doFinal(message));
        message[message.length - 1] ^= 1;
        try {
            dec.doFinal(message);
            fail("변조를 감지해야 한다.");
        } catch (BadPaddingException expected) {
            assertTrue(true);
        }
    }

    /**
     * JDK 의 ML-KEM 이 만든 키로 하이브리드 암호화를 하고 복호화할 수 있는지 확인한다. 내장 ML-KEM 이 없는 JDK 에서는 건너뛴다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void worksWithJdkKeys() throws Exception {
        KeyPair jdk;
        try {
            jdk = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
        } catch (NoSuchAlgorithmException e) {
            assumeNoException(e);
            return;
        }
        byte[] data = SymmetricKeys.randomBytes(50, null);
        JqrlCipher enc = JqrlCipher.getInstance("ML-KEM-768/AES-256-GCM");
        enc.init(JqrlCipher.ENCRYPT_MODE, jdk.getPublic());
        byte[] message = enc.doFinal(data);
        JqrlCipher dec = JqrlCipher.getInstance("ML-KEM-768/AES-256-GCM");
        dec.init(JqrlCipher.DECRYPT_MODE, jdk.getPrivate());
        assertArrayEquals(data, dec.doFinal(message));
    }
}
