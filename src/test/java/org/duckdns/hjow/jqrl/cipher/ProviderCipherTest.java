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

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.junit.Assume.assumeNoException;

import java.security.Key;
import java.security.Provider;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.duckdns.hjow.jqrl.key.JqrlSecretKey;
import org.duckdns.hjow.jqrl.provider.JqrlProvider;
import org.duckdns.hjow.jqrl.spec.AeadParameterSpec;
import org.duckdns.hjow.jqrl.symmetric.AesGcm;
import org.duckdns.hjow.jqrl.symmetric.SymmetricKeys;
import org.junit.Test;

/**
 * JQRL Provider 를 거쳐 {@code javax.crypto.Cipher} 로 대칭 암호를 쓰는 경로를 검증하는 테스트이다.
 * Oracle JDK 는 서명되지 않은 Provider 의 {@code Cipher} 를 거부하므로, 그런 JVM 에서는 건너뛴다.
 * (건너뛴다는 것 자체가 이 경로의 제약이며, 그때는 {@link JqrlCipher} 를 쓴다.)
 */
public class ProviderCipherTest {

    /**
     * JUnit 이 테스트 인스턴스를 만들 때 사용하는 기본 생성자이다. 직접 호출하지 않는다.
     */
    public ProviderCipherTest() {
    }

    /**
     * Provider 에서 {@code Cipher} 를 꺼낸다. 이 JVM 이 거부하면 테스트를 건너뛴다.
     *
     * @param transformation 변환 이름
     * @param provider Provider
     * @return 꺼낸 {@code Cipher}
     */
    private static Cipher cipherOrSkip(String transformation, Provider provider) {
        try {
            return Cipher.getInstance(transformation, provider);
        } catch (Exception e) {
            assumeNoException("이 JVM 은 서명되지 않은 Provider 의 Cipher 를 거부한다 : " + e, e);
            return null;
        }
    }

    /**
     * 자바 7 이상의 {@code Cipher.updateAAD} 를 리플렉션으로 부른다.
     *
     * @param cipher 초기화한 암호기
     * @param aad 추가 인증 데이터
     * @throws Exception 호출에 실패한 경우
     */
    private static void updateAad(Cipher cipher, byte[] aad) throws Exception {
        Cipher.class.getMethod("updateAAD", byte[].class).invoke(cipher, (Object) aad);
    }

    /**
     * Provider 를 거친 AES-256-GCM 이 직접 호출한 결과와 같고 왕복되는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void aesGcmThroughProvider() throws Exception {
        Provider provider = new JqrlProvider();
        JqrlSecretKey key = SymmetricKeys.generateAesKey(null);
        byte[] aad = SymmetricKeys.randomBytes(20, null);
        byte[] data = SymmetricKeys.randomBytes(100, null);

        Cipher enc = cipherOrSkip("AES_256/GCM/NoPadding", provider);
        assertSame(provider, enc.getProvider());
        enc.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key.getEncoded(), "AES"));
        byte[] nonce = enc.getIV();
        assertNotNull(nonce);
        updateAad(enc, aad);
        byte[] sealed = enc.doFinal(data);
        assertArrayEquals(new AesGcm().encrypt(key.getEncoded(), nonce, aad, data, 16), sealed);

        Cipher dec = cipherOrSkip("AES/GCM/NoPadding", provider);
        dec.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(nonce));
        updateAad(dec, aad);
        assertArrayEquals(data, dec.doFinal(sealed));

        sealed[0] ^= 1;
        dec.init(Cipher.DECRYPT_MODE, key, new AeadParameterSpec(nonce, 128));
        updateAad(dec, aad);
        try {
            dec.doFinal(sealed);
            fail("변조를 감지해야 한다.");
        } catch (BadPaddingException expected) {
            assertTrue(true);
        }
    }

    /**
     * Provider 를 거친 ChaCha20-Poly1305 와 키 감싸기가 동작하는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void chaChaAndWrapThroughProvider() throws Exception {
        Provider provider = new JqrlProvider();
        JqrlSecretKey key = SymmetricKeys.generateChaCha20Key(null);
        byte[] data = SymmetricKeys.randomBytes(33, null);
        Cipher enc = cipherOrSkip("ChaCha20-Poly1305", provider);
        enc.init(Cipher.ENCRYPT_MODE, key);
        byte[] nonce = enc.getIV();
        byte[] sealed = enc.doFinal(data);
        Cipher dec = cipherOrSkip("ChaCha20-Poly1305", provider);
        dec.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(nonce));
        assertArrayEquals(data, dec.doFinal(sealed));

        JqrlSecretKey kek = SymmetricKeys.generateAesKey(null);
        Cipher wrapper = cipherOrSkip("AES_256/GCM/NoPadding", provider);
        wrapper.init(Cipher.WRAP_MODE, kek);
        byte[] wrappedNonce = wrapper.getIV();
        byte[] wrapped = wrapper.wrap(key);
        Cipher unwrapper = cipherOrSkip("AES_256/GCM/NoPadding", provider);
        unwrapper.init(Cipher.UNWRAP_MODE, kek, new IvParameterSpec(wrappedNonce));
        Key restored = unwrapper.unwrap(wrapped, "ChaCha20", Cipher.SECRET_KEY);
        assertArrayEquals(key.getEncoded(), restored.getEncoded());
        assertEquals("ChaCha20", restored.getAlgorithm());
    }
}
