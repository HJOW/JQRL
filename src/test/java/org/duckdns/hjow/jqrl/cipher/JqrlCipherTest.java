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
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;

import javax.crypto.BadPaddingException;
import javax.crypto.ShortBufferException;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.duckdns.hjow.jqrl.key.JqrlSecretKey;
import org.duckdns.hjow.jqrl.spec.AeadParameterSpec;
import org.duckdns.hjow.jqrl.symmetric.AesGcm;
import org.duckdns.hjow.jqrl.symmetric.ChaCha20Poly1305;
import org.duckdns.hjow.jqrl.symmetric.SymmetricKeys;
import org.duckdns.hjow.jqrl.symmetric.TagMismatchException;
import org.duckdns.hjow.jqrl.util.Hex;
import org.junit.Test;

/**
 * {@link JqrlCipher} 파사드와 {@link CoreCipherSpi} 어댑터를 검증하는 테스트이다.
 * 어댑터는 같은 패키지에서 SPI 메소드를 직접 불러 검증하므로 Oracle JDK 의 Provider 서명 검사와 상관없이 실행된다.
 */
public class JqrlCipherTest {

    /**
     * 추가 인증 데이터로 쓰는 값이다.
     */
    private static final byte[] AAD = Hex.decode("feedfacedeadbeeffeedfacedeadbeefabaddad2");

    /**
     * JUnit 이 테스트 인스턴스를 만들 때 사용하는 기본 생성자이다. 직접 호출하지 않는다.
     */
    public JqrlCipherTest() {
    }

    /**
     * 무작위 평문을 만든다.
     *
     * @param length 길이
     * @return 평문
     */
    private static byte[] plain(int length) {
        return SymmetricKeys.randomBytes(length, null);
    }

    /**
     * AES-GCM 으로 암호화하고 복호화해 원래 평문이 돌아오는지, nonce 를 전달하는 방식이 동작하는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void aesGcmRoundTrip() throws Exception {
        JqrlSecretKey key = SymmetricKeys.generateAesKey(null);
        byte[] data = plain(123);
        JqrlCipher enc = JqrlCipher.getInstance("AES_256/GCM/NoPadding");
        assertEquals("AES_256/GCM/NoPadding", enc.getAlgorithm());
        assertEquals(16, enc.getBlockSize());
        assertEquals(256, enc.getKeySize(key));
        enc.init(JqrlCipher.ENCRYPT_MODE, key);
        byte[] nonce = enc.getIV();
        assertEquals(12, nonce.length);
        enc.updateAAD(AAD);
        assertEquals(123 + 16, enc.getOutputSize(123));
        byte[] sealed = enc.doFinal(data);
        assertEquals(123 + 16, sealed.length);

        JqrlCipher dec = JqrlCipher.getInstance("AES/GCM/NoPadding");
        dec.init(JqrlCipher.DECRYPT_MODE, key, new AeadParameterSpec(nonce, 128));
        dec.updateAAD(AAD);
        assertArrayEquals(data, dec.doFinal(sealed));
        assertArrayEquals(new AesGcm().encrypt(key.getEncoded(), nonce, AAD, data, 16), sealed);
    }

    /**
     * ChaCha20-Poly1305 도 같은 방식으로 왕복되는지 확인한다. nonce 는 {@code IvParameterSpec} 으로 준다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void chaChaRoundTrip() throws Exception {
        JqrlSecretKey key = SymmetricKeys.generateChaCha20Key(null);
        byte[] data = plain(77);
        JqrlCipher enc = JqrlCipher.getInstance("ChaCha20-Poly1305");
        assertEquals(0, enc.getBlockSize());
        enc.init(JqrlCipher.ENCRYPT_MODE, key);
        byte[] nonce = enc.getIV();
        byte[] sealed = enc.doFinal(data);

        JqrlCipher dec = JqrlCipher.getInstance("chacha20-poly1305");
        dec.init(JqrlCipher.DECRYPT_MODE, key, new IvParameterSpec(nonce));
        assertArrayEquals(data, dec.doFinal(sealed));
        assertArrayEquals(new ChaCha20Poly1305().encrypt(key.getEncoded(), nonce, null, data, 16), sealed);
    }

    /**
     * NIST GCM 시험 벡터 16 이 {@code IvParameterSpec} 과 {@code SecretKeySpec} 으로도 맞는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void nistVectorThroughFacade() throws Exception {
        Key key = new SecretKeySpec(Hex.decode("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308"), "AES");
        byte[] nonce = Hex.decode("cafebabefacedbaddecaf888");
        byte[] data = Hex.decode("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                + "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39");
        JqrlCipher cipher = JqrlCipher.getInstance("AES-256-GCM");
        cipher.init(JqrlCipher.ENCRYPT_MODE, key, new IvParameterSpec(nonce));
        cipher.updateAAD(AAD, 0, AAD.length);
        assertEquals("522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
                + "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662" + "76fc6ece0f4e1768cddf8853bb2d551b",
                Hex.encode(cipher.doFinal(data)));
    }

    /**
     * 데이터를 나눠서 {@code update} 해도 한 번에 {@code doFinal} 한 것과 같고, {@code doFinal()} 만 부를 수도 있는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void incrementalUpdates() throws Exception {
        JqrlSecretKey key = SymmetricKeys.generateAesKey(null);
        byte[] nonce = SymmetricKeys.randomBytes(12, null);
        byte[] data = plain(100);
        JqrlCipher one = JqrlCipher.getInstance("AES_256/GCM/NoPadding");
        one.init(JqrlCipher.ENCRYPT_MODE, key, new AeadParameterSpec(nonce, 128));
        byte[] expected = one.doFinal(data);

        JqrlCipher parts = JqrlCipher.getInstance("AES_256/GCM/NoPadding");
        parts.init(JqrlCipher.ENCRYPT_MODE, key, new AeadParameterSpec(nonce, 128));
        assertEquals(0, parts.update(data, 0, 30).length);
        assertEquals(0, parts.update(data, 30, 50).length);
        parts.update(java.util.Arrays.copyOfRange(data, 80, 90));
        assertArrayEquals(expected, parts.doFinal(data, 90, 10));

        JqrlCipher empty = JqrlCipher.getInstance("AES_256/GCM/NoPadding");
        empty.init(JqrlCipher.ENCRYPT_MODE, key, new AeadParameterSpec(nonce, 128));
        empty.update(data);
        assertArrayEquals(expected, empty.doFinal());
    }

    /**
     * 암호문, 추가 인증 데이터, nonce 가 바뀌면 {@code BadPaddingException} 이 나는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void tamperingIsRejected() throws Exception {
        JqrlSecretKey key = SymmetricKeys.generateAesKey(null);
        JqrlCipher enc = JqrlCipher.getInstance("AES_256/GCM/NoPadding");
        enc.init(JqrlCipher.ENCRYPT_MODE, key);
        enc.updateAAD(AAD);
        byte[] nonce = enc.getIV();
        byte[] sealed = enc.doFinal(plain(40));

        byte[] flipped = sealed.clone();
        flipped[5] ^= 1;
        expectBadTag(key, nonce, AAD, flipped);
        expectBadTag(key, nonce, null, sealed);
        byte[] otherNonce = nonce.clone();
        otherNonce[0] ^= 1;
        expectBadTag(key, otherNonce, AAD, sealed);
        expectBadTag(key, nonce, AAD, new byte[3]);

        JqrlCipher ok = JqrlCipher.getInstance("AES_256/GCM/NoPadding");
        ok.init(JqrlCipher.DECRYPT_MODE, key, new AeadParameterSpec(nonce, 128));
        ok.updateAAD(AAD);
        assertEquals(40, ok.doFinal(sealed).length);
    }

    /**
     * 복호화가 {@code BadPaddingException} 으로 실패하는지 확인한다.
     *
     * @param key 키
     * @param nonce nonce
     * @param aad 추가 인증 데이터 ({@code null} 가능)
     * @param sealed 암호문과 태그
     * @throws Exception 예기치 못한 오류
     */
    private static void expectBadTag(Key key, byte[] nonce, byte[] aad, byte[] sealed) throws Exception {
        JqrlCipher dec = JqrlCipher.getInstance("AES_256/GCM/NoPadding");
        dec.init(JqrlCipher.DECRYPT_MODE, key, new AeadParameterSpec(nonce, 128));
        if (aad != null) {
            dec.updateAAD(aad);
        }
        try {
            dec.doFinal(sealed);
            fail("변조를 감지하지 못했다.");
        } catch (BadPaddingException expected) {
            assertTrue(expected instanceof TagMismatchException);
        }
    }

    /**
     * 같은 키와 nonce 로 다시 암호화하는 것과, 끝낸 암호기를 다시 초기화 없이 쓰는 것을 막는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void nonceReuseIsBlocked() throws Exception {
        JqrlSecretKey key = SymmetricKeys.generateAesKey(null);
        byte[] nonce = SymmetricKeys.randomBytes(12, null);
        AeadParameterSpec spec = new AeadParameterSpec(nonce, 128);
        JqrlCipher cipher = JqrlCipher.getInstance("AES_256/GCM/NoPadding");
        cipher.init(JqrlCipher.ENCRYPT_MODE, key, spec);
        cipher.doFinal(plain(5));
        try {
            cipher.doFinal(plain(5));
            fail("초기화 없이 다시 암호화할 수 없어야 한다.");
        } catch (IllegalStateException expected) {
            assertTrue(true);
        }
        try {
            cipher.init(JqrlCipher.ENCRYPT_MODE, key, spec);
            fail("같은 키와 nonce 로 다시 초기화할 수 없어야 한다.");
        } catch (InvalidAlgorithmParameterException expected) {
            assertTrue(true);
        }
        cipher.init(JqrlCipher.ENCRYPT_MODE, key, new AeadParameterSpec(SymmetricKeys.randomBytes(12, null), 128));
        cipher.doFinal(plain(5));
    }

    /**
     * 잘못된 키, 파라미터, 사용 순서를 거부하는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void rejectsBadUsage() throws Exception {
        JqrlCipher cipher = JqrlCipher.getInstance("AES_256/GCM/NoPadding");
        try {
            cipher.doFinal(new byte[1]);
            fail("초기화 전에는 쓸 수 없어야 한다.");
        } catch (IllegalStateException expected) {
            assertTrue(true);
        }
        try {
            cipher.init(JqrlCipher.ENCRYPT_MODE, new SecretKeySpec(new byte[16], "AES"));
            fail("16바이트 키는 거부해야 한다.");
        } catch (InvalidKeyException expected) {
            assertTrue(true);
        }
        try {
            cipher.init(JqrlCipher.ENCRYPT_MODE, new SecretKeySpec(new byte[32], "DES"));
            fail("알고리즘 이름이 다른 키는 거부해야 한다.");
        } catch (InvalidKeyException expected) {
            assertTrue(true);
        }
        try {
            cipher.init(JqrlCipher.DECRYPT_MODE, SymmetricKeys.generateAesKey(null));
            fail("복호화에 nonce 가 없으면 거부해야 한다.");
        } catch (InvalidKeyException expected) {
            assertTrue(true);
        }
        try {
            cipher.init(JqrlCipher.ENCRYPT_MODE, SymmetricKeys.generateAesKey(null), new AeadParameterSpec(new byte[0], 128));
            fail("빈 nonce 는 거부해야 한다.");
        } catch (InvalidAlgorithmParameterException expected) {
            assertTrue(true);
        }
        try {
            cipher.init(JqrlCipher.ENCRYPT_MODE, SymmetricKeys.generateAesKey(null),
                    new AeadParameterSpec(new byte[12], 64));
            fail("64비트 태그는 거부해야 한다.");
        } catch (InvalidAlgorithmParameterException expected) {
            assertTrue(true);
        }
        cipher.init(JqrlCipher.ENCRYPT_MODE, SymmetricKeys.generateAesKey(null));
        cipher.update(new byte[3]);
        try {
            cipher.updateAAD(new byte[3]);
            fail("데이터를 넣은 뒤에는 추가 인증 데이터를 넣을 수 없어야 한다.");
        } catch (IllegalStateException expected) {
            assertTrue(true);
        }
        try {
            JqrlCipher.getInstance("DES/CBC/PKCS5Padding");
            fail("지원하지 않는 변환은 거부해야 한다.");
        } catch (NoSuchAlgorithmException expected) {
            assertTrue(true);
        }
        try {
            JqrlCipher.getInstance(null);
            fail("null 은 거부해야 한다.");
        } catch (NoSuchAlgorithmException expected) {
            assertTrue(true);
        }
        try {
            cipher.init(9, SymmetricKeys.generateAesKey(null));
            fail("알 수 없는 모드는 거부해야 한다.");
        } catch (java.security.InvalidParameterException expected) {
            assertTrue(true);
        }
    }

    /**
     * 출력 배열에 쓰는 {@code doFinal} 이 공간이 모자라면 상태를 바꾸지 않고 예외를 던지는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void doFinalIntoBuffer() throws Exception {
        JqrlSecretKey key = SymmetricKeys.generateAesKey(null);
        JqrlCipher cipher = JqrlCipher.getInstance("AES_256/GCM/NoPadding");
        cipher.init(JqrlCipher.ENCRYPT_MODE, key);
        byte[] data = plain(20);
        try {
            cipher.doFinal(data, 0, 20, new byte[35], 0);
            fail("공간이 모자라면 예외가 나야 한다.");
        } catch (ShortBufferException expected) {
            assertTrue(true);
        }
        byte[] out = new byte[40];
        assertEquals(36, cipher.doFinal(data, 0, 20, out, 4));
        JqrlCipher dec = JqrlCipher.getInstance("AES_256/GCM/NoPadding");
        dec.init(JqrlCipher.DECRYPT_MODE, key, cipher.getParameterSpec());
        assertArrayEquals(data, dec.doFinal(out, 4, 36));
    }

    /**
     * 키 감싸기와 풀기가 되고, 변조되면 풀 수 없는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void wrapAndUnwrap() throws Exception {
        JqrlSecretKey kek = SymmetricKeys.generateAesKey(null);
        JqrlSecretKey target = SymmetricKeys.generateChaCha20Key(null);
        JqrlCipher wrapper = JqrlCipher.getInstance("AES_256/GCM/NoPadding");
        wrapper.init(JqrlCipher.WRAP_MODE, kek);
        byte[] nonce = wrapper.getIV();
        byte[] wrapped = wrapper.wrap(target);
        assertEquals(32 + 16, wrapped.length);

        JqrlCipher unwrapper = JqrlCipher.getInstance("AES_256/GCM/NoPadding");
        unwrapper.init(JqrlCipher.UNWRAP_MODE, kek, new AeadParameterSpec(nonce, 128));
        Key restored = unwrapper.unwrap(wrapped, "ChaCha20", JqrlCipher.SECRET_KEY);
        assertEquals("ChaCha20", restored.getAlgorithm());
        assertArrayEquals(target.getEncoded(), restored.getEncoded());

        wrapped[0] ^= 1;
        unwrapper.init(JqrlCipher.UNWRAP_MODE, kek, new AeadParameterSpec(nonce, 128));
        try {
            unwrapper.unwrap(wrapped, "ChaCha20", JqrlCipher.SECRET_KEY);
            fail("변조된 키는 풀 수 없어야 한다.");
        } catch (InvalidKeyException expected) {
            assertTrue(expected.getCause() instanceof BadPaddingException);
        }
        try {
            unwrapper.unwrap(wrapped, "RSA", 1);
            fail("비밀키가 아닌 종류는 거부해야 한다.");
        } catch (NoSuchAlgorithmException expected) {
            assertTrue(true);
        }
    }

    /**
     * 자바 7 이상의 {@code GCMParameterSpec} 을 받는지 확인한다. 클래스가 없는 JDK 에서는 건너뛴다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void acceptsGcmParameterSpec() throws Exception {
        Class<?> specClass;
        try {
            specClass = Class.forName("javax.crypto.spec.GCMParameterSpec");
        } catch (ClassNotFoundException e) {
            org.junit.Assume.assumeNoException(e);
            return;
        }
        JqrlSecretKey key = SymmetricKeys.generateAesKey(null);
        byte[] nonce = SymmetricKeys.randomBytes(12, null);
        java.security.spec.AlgorithmParameterSpec spec = (java.security.spec.AlgorithmParameterSpec) specClass
                .getConstructor(int.class, byte[].class).newInstance(120, nonce);
        JqrlCipher cipher = JqrlCipher.getInstance("AES_256/GCM/NoPadding");
        cipher.init(JqrlCipher.ENCRYPT_MODE, key, spec);
        byte[] sealed = cipher.doFinal(plain(10));
        assertEquals(10 + 15, sealed.length);
        AeadParameterSpec reported = (AeadParameterSpec) cipher.getParameterSpec();
        assertEquals(120, reported.getTagLengthBits());
        assertArrayEquals(nonce, reported.getNonce());
    }

    /**
     * {@link AeadParameterSpec} 의 인자 검사와 복사 동작을 확인한다.
     */
    @Test
    public void parameterSpecValidatesAndCopies() {
        byte[] nonce = new byte[12];
        AeadParameterSpec spec = new AeadParameterSpec(nonce, 128);
        nonce[0] = 1;
        assertEquals(0, spec.getNonce()[0]);
        spec.getNonce()[1] = 9;
        assertEquals(0, spec.getNonce()[1]);
        int[] bad = {0, -8, 7, 129};
        for (int i = 0; i < bad.length; i++) {
            try {
                new AeadParameterSpec(nonce, bad[i]);
                fail("태그 길이 " + bad[i] + " 는 거부해야 한다.");
            } catch (IllegalArgumentException expected) {
                assertTrue(true);
            }
        }
        try {
            new AeadParameterSpec(null, 128);
            fail("null nonce 는 거부해야 한다.");
        } catch (IllegalArgumentException expected) {
            assertTrue(true);
        }
    }

    /**
     * SPI 어댑터({@link AesGcmCipherSpi})를 같은 패키지에서 직접 불러 JDK 의 Provider 검사 없이 동작을 검증한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void spiAdapterWorks() throws Exception {
        AesGcmCipherSpi spi = new AesGcmCipherSpi();
        JqrlSecretKey key = SymmetricKeys.generateAesKey(null);
        assertNull(spi.engineGetIV());
        assertEquals(16, spi.engineGetBlockSize());
        assertEquals(256, spi.engineGetKeySize(key));
        assertNull(spi.engineGetParameters());
        spi.engineSetMode("gcm");
        spi.engineSetPadding("NOPADDING");
        try {
            spi.engineSetMode("CBC");
            fail("다른 모드는 거부해야 한다.");
        } catch (NoSuchAlgorithmException expected) {
            assertTrue(true);
        }
        try {
            spi.engineSetPadding("PKCS5Padding");
            fail("다른 패딩은 거부해야 한다.");
        } catch (javax.crypto.NoSuchPaddingException expected) {
            assertTrue(true);
        }
        spi.engineInit(1, key, new SecureRandom());
        byte[] nonce = spi.engineGetIV();
        assertNotNull(nonce);
        byte[] data = plain(50);
        spi.engineUpdateAAD(AAD, 0, AAD.length);
        assertEquals(0, spi.engineUpdate(data, 0, 10).length);
        byte[] out = new byte[66];
        assertEquals(66, spi.engineDoFinal(data, 10, 40, out, 0));

        AesGcmCipherSpi dec = new AesGcmCipherSpi();
        dec.engineInit(2, key, new AeadParameterSpec(nonce, 128), null);
        dec.engineUpdateAAD(AAD, 0, AAD.length);
        assertArrayEquals(data, dec.engineDoFinal(out, 0, 66));
        try {
            new AesGcmCipherSpi().engineInit(2, key, new SecureRandom());
            fail("복호화에 nonce 가 없으면 거부해야 한다.");
        } catch (InvalidKeyException expected) {
            assertTrue(true);
        }
        try {
            spi.engineDoFinal(data, 0, 1, new byte[1], 0);
            fail("암호화를 마친 뒤에는 다시 초기화해야 한다.");
        } catch (IllegalStateException expected) {
            assertTrue(true);
        } catch (ShortBufferException e) {
            fail("공간 검사보다 상태 검사가 먼저여야 한다.");
        }
    }
}
