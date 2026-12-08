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
package org.duckdns.hjow.jqrl.symmetric;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.junit.Assume.assumeNoException;

import java.security.GeneralSecurityException;
import java.security.SecureRandom;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.duckdns.hjow.jqrl.key.JqrlSecretKey;
import org.duckdns.hjow.jqrl.util.Hex;
import org.junit.Test;

/**
 * {@link AesGcm} 과 {@link ChaCha20Poly1305} 를 검증하는 테스트이다.
 * NIST GCM 시험 벡터, RFC 8439 의 예제 벡터를 쓰고, JDK 에 내장된 구현이 있으면 무작위 입력으로 비교한다.
 */
public class AeadTest {

    /**
     * JUnit 이 테스트 인스턴스를 만들 때 사용하는 기본 생성자이다. 직접 호출하지 않는다.
     */
    public AeadTest() {
    }

    /**
     * ASCII 문자열을 바이트로 바꾼다.
     *
     * @param text ASCII 문자열
     * @return 바이트 배열
     */
    private static byte[] ascii(String text) {
        byte[] out = new byte[text.length()];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) text.charAt(i);
        }
        return out;
    }

    /**
     * JDK 의 {@code Cipher.updateAAD} (자바 7 이상)를 리플렉션으로 부른다. 자바 6 으로 컴파일해야 하기 때문이다.
     *
     * @param cipher 초기화한 암호기
     * @param aad 추가 인증 데이터
     * @throws Exception 호출에 실패한 경우
     */
    private static void updateAad(Cipher cipher, byte[] aad) throws Exception {
        Cipher.class.getMethod("updateAAD", byte[].class).invoke(cipher, (Object) aad);
    }

    /**
     * NIST GCM 시험 벡터 13 (AES-256, 빈 평문, 빈 AAD)을 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void gcmTestCase13() throws Exception {
        byte[] key = new byte[32];
        byte[] nonce = new byte[12];
        byte[] sealed = new AesGcm().encrypt(key, nonce, null, new byte[0], 16);
        assertEquals("530f8afbc74536b9a963b4f1c4cb738b", Hex.encode(sealed));
        assertEquals(0, new AesGcm().decrypt(key, nonce, null, sealed, 16).length);
    }

    /**
     * NIST GCM 시험 벡터 14 (AES-256, 16바이트 0 평문)을 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void gcmTestCase14() throws Exception {
        byte[] key = new byte[32];
        byte[] nonce = new byte[12];
        byte[] sealed = new AesGcm().encrypt(key, nonce, null, new byte[16], 16);
        assertEquals("cea7403d4d606b6e074ec5d3baf39d18" + "d0d1c8a799996bf0265b98b5d48ab919", Hex.encode(sealed));
        assertArrayEquals(new byte[16], new AesGcm().decrypt(key, nonce, null, sealed, 16));
    }

    /**
     * NIST GCM 시험 벡터 16 (AES-256, 60바이트 평문, 20바이트 AAD)을 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void gcmTestCase16() throws Exception {
        byte[] key = Hex.decode("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
        byte[] nonce = Hex.decode("cafebabefacedbaddecaf888");
        byte[] plain = Hex.decode("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                + "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39");
        byte[] aad = Hex.decode("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        byte[] sealed = new AesGcm().encrypt(key, nonce, aad, plain, 16);
        assertEquals("522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
                + "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662" + "76fc6ece0f4e1768cddf8853bb2d551b",
                Hex.encode(sealed));
        assertArrayEquals(plain, new AesGcm().decrypt(key, nonce, aad, sealed, 16));
    }

    /**
     * RFC 8439 의 2.8.2 예제(ChaCha20-Poly1305 AEAD)를 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void chaChaPolyRfc8439Example() throws Exception {
        byte[] key = new byte[32];
        for (int i = 0; i < 32; i++) {
            key[i] = (byte) (0x80 + i);
        }
        byte[] nonce = Hex.decode("070000004041424344454647");
        byte[] aad = Hex.decode("50515253c0c1c2c3c4c5c6c7");
        byte[] plain = ascii("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the "
                + "future, sunscreen would be it.");
        byte[] sealed = new ChaCha20Poly1305().encrypt(key, nonce, aad, plain, 16);
        assertEquals("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
                + "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
                + "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
                + "3ff4def08e4b7a9de576d26586cec64b6116" + "1ae10b594f09e26a7e902ecbd0600691", Hex.encode(sealed));
        assertArrayEquals(plain, new ChaCha20Poly1305().decrypt(key, nonce, aad, sealed, 16));
    }

    /**
     * RFC 8439 의 2.5.2 예제(Poly1305)를 확인한다.
     */
    @Test
    public void poly1305Rfc8439Example() {
        byte[] key = Hex.decode("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
        Poly1305 poly = new Poly1305(key);
        byte[] message = ascii("Cryptographic Forum Research Group");
        poly.update(message, 0, message.length);
        assertEquals("a8061dc1305136c6c22b8baf0c0127a9", Hex.encode(poly.finish()));
    }

    /**
     * RFC 8439 의 2.3.2 예제(ChaCha20 블록)를 확인한다.
     */
    @Test
    public void chaCha20BlockRfc8439Example() {
        byte[] key = new byte[32];
        for (int i = 0; i < 32; i++) {
            key[i] = (byte) i;
        }
        byte[] block = new byte[64];
        ChaCha20.block(key, Hex.decode("000000090000004a00000000"), 1, block);
        assertEquals("10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
                + "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e", Hex.encode(block));
    }

    /**
     * 두 알고리즘 모두 왕복(암호화 후 복호화)이 되고, 다양한 길이와 AAD 에서 동작하는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void roundTripVariousLengths() throws Exception {
        SecureRandom random = new SecureRandom();
        Aead[] algorithms = {new AesGcm(), new ChaCha20Poly1305()};
        int[] lengths = {0, 1, 15, 16, 17, 63, 64, 65, 127, 128, 129, 1000};
        for (int a = 0; a < algorithms.length; a++) {
            Aead aead = algorithms[a];
            for (int i = 0; i < lengths.length; i++) {
                byte[] key = SymmetricKeys.randomBytes(aead.getKeyLength(), random);
                byte[] nonce = SymmetricKeys.randomBytes(aead.getDefaultNonceLength(), random);
                byte[] aad = SymmetricKeys.randomBytes(lengths[(i + 3) % lengths.length], random);
                byte[] plain = SymmetricKeys.randomBytes(lengths[i], random);
                byte[] sealed = aead.encrypt(key, nonce, aad, plain, aead.getDefaultTagLength());
                assertEquals(plain.length + 16, sealed.length);
                assertArrayEquals(aead.getName() + " 길이 " + lengths[i], plain,
                        aead.decrypt(key, nonce, aad, sealed, aead.getDefaultTagLength()));
            }
        }
    }

    /**
     * 암호문, 태그, AAD, nonce, 키를 1비트만 바꿔도 복호화가 실패하는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void tamperingIsDetected() throws Exception {
        SecureRandom random = new SecureRandom();
        Aead[] algorithms = {new AesGcm(), new ChaCha20Poly1305()};
        for (int a = 0; a < algorithms.length; a++) {
            Aead aead = algorithms[a];
            byte[] key = SymmetricKeys.randomBytes(32, random);
            byte[] nonce = SymmetricKeys.randomBytes(12, random);
            byte[] aad = SymmetricKeys.randomBytes(20, random);
            byte[] plain = SymmetricKeys.randomBytes(50, random);
            byte[] sealed = aead.encrypt(key, nonce, aad, plain, 16);
            for (int i = 0; i < sealed.length; i++) {
                byte[] bad = sealed.clone();
                bad[i] ^= 0x01;
                expectTagFailure(aead, key, nonce, aad, bad);
            }
            byte[] badAad = aad.clone();
            badAad[0] ^= 0x80;
            expectTagFailure(aead, key, nonce, badAad, sealed);
            expectTagFailure(aead, key, nonce, null, sealed);
            byte[] badNonce = nonce.clone();
            badNonce[11] ^= 1;
            expectTagFailure(aead, key, badNonce, aad, sealed);
            byte[] badKey = key.clone();
            badKey[31] ^= 1;
            expectTagFailure(aead, badKey, nonce, aad, sealed);
            expectTagFailure(aead, key, nonce, aad, new byte[15]);
            expectTagFailure(aead, key, nonce, aad, sealed, sealed.length - 1);
        }
    }

    /**
     * 복호화가 {@link TagMismatchException} 으로 실패하는지 확인한다.
     *
     * @param aead 알고리즘
     * @param key 키
     * @param nonce nonce
     * @param aad 추가 인증 데이터
     * @param sealed 암호문과 태그
     */
    private static void expectTagFailure(Aead aead, byte[] key, byte[] nonce, byte[] aad, byte[] sealed) {
        expectTagFailure(aead, key, nonce, aad, sealed, sealed.length);
    }

    /**
     * 암호문의 앞 {@code length} 바이트만 써서 복호화가 실패하는지 확인한다.
     *
     * @param aead 알고리즘
     * @param key 키
     * @param nonce nonce
     * @param aad 추가 인증 데이터
     * @param sealed 암호문과 태그
     * @param length 사용할 길이
     */
    private static void expectTagFailure(Aead aead, byte[] key, byte[] nonce, byte[] aad, byte[] sealed, int length) {
        byte[] input = new byte[length];
        System.arraycopy(sealed, 0, input, 0, length);
        try {
            aead.decrypt(key, nonce, aad, input, 16);
            fail(aead.getName() + " : 변조를 감지하지 못했다.");
        } catch (TagMismatchException expected) {
            assertTrue(true);
        }
    }

    /**
     * 짧은 태그와 긴 nonce 를 쓰는 AES-GCM 이 왕복되는지, 잘못된 인자는 거부하는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void gcmTagAndNonceLengths() throws Exception {
        AesGcm gcm = new AesGcm();
        byte[] key = new byte[32];
        byte[] plain = ascii("짧은 태그와 긴 nonce 확인");
        for (int tag = 12; tag <= 16; tag++) {
            byte[] nonce = SymmetricKeys.randomBytes(tag == 16 ? 60 : 8, null);
            byte[] sealed = gcm.encrypt(key, nonce, null, plain, tag);
            assertEquals(plain.length + tag, sealed.length);
            assertArrayEquals(plain, gcm.decrypt(key, nonce, null, sealed, tag));
        }
        assertFalse(gcm.isValidTagLength(11));
        assertFalse(gcm.isValidTagLength(17));
        assertFalse(gcm.isValidNonceLength(0));
        try {
            gcm.encrypt(new byte[16], new byte[12], null, plain, 16);
            fail("32바이트가 아닌 키는 거부해야 한다.");
        } catch (IllegalArgumentException expected) {
            assertTrue(true);
        }
        try {
            gcm.encrypt(key, new byte[0], null, plain, 16);
            fail("빈 nonce 는 거부해야 한다.");
        } catch (IllegalArgumentException expected) {
            assertTrue(true);
        }
        try {
            new ChaCha20Poly1305().encrypt(key, new byte[8], null, plain, 16);
            fail("12바이트가 아닌 nonce 는 거부해야 한다.");
        } catch (IllegalArgumentException expected) {
            assertTrue(true);
        }
        try {
            new ChaCha20Poly1305().encrypt(key, new byte[12], null, plain, 12);
            fail("16바이트가 아닌 태그는 거부해야 한다.");
        } catch (IllegalArgumentException expected) {
            assertTrue(true);
        }
    }

    /**
     * JDK 의 AES-GCM(JDK 8 이상)과 무작위 입력에서 결과가 같은지 비교한다. 256비트 키가 허용되지 않는 JDK 에서는 건너뛴다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void gcmMatchesJdk() throws Exception {
        SecureRandom random = new SecureRandom();
        Class<?> specClass;
        try {
            specClass = Class.forName("javax.crypto.spec.GCMParameterSpec");
            Cipher probe = Cipher.getInstance("AES/GCM/NoPadding");
            probe.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[32], "AES"),
                    (java.security.spec.AlgorithmParameterSpec) specClass.getConstructor(int.class, byte[].class)
                            .newInstance(128, new byte[12]));
        } catch (Exception e) {
            assumeNoException(e);
            return;
        }
        int[] nonceLengths = {12, 12, 12, 8, 16, 60};
        for (int n = 0; n < 60; n++) {
            byte[] key = SymmetricKeys.randomBytes(32, random);
            byte[] nonce = SymmetricKeys.randomBytes(nonceLengths[n % nonceLengths.length], random);
            byte[] aad = SymmetricKeys.randomBytes(random.nextInt(80), random);
            byte[] plain = SymmetricKeys.randomBytes(random.nextInt(300), random);
            int tagBytes = 12 + random.nextInt(5);
            java.security.spec.AlgorithmParameterSpec spec = (java.security.spec.AlgorithmParameterSpec) specClass
                    .getConstructor(int.class, byte[].class).newInstance(tagBytes * 8, nonce);
            Cipher jdk = Cipher.getInstance("AES/GCM/NoPadding");
            jdk.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), spec);
            updateAad(jdk, aad);
            byte[] expected = jdk.doFinal(plain);
            assertArrayEquals("암호화 nonce " + nonce.length + " 태그 " + tagBytes, expected,
                    new AesGcm().encrypt(key, nonce, aad, plain, tagBytes));
            assertArrayEquals(plain, new AesGcm().decrypt(key, nonce, aad, expected, tagBytes));
        }
    }

    /**
     * JDK 의 ChaCha20-Poly1305(JDK 11 이상)와 무작위 입력에서 결과가 같은지 비교한다. 내장되지 않은 JDK 에서는 건너뛴다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void chaChaPolyMatchesJdk() throws Exception {
        SecureRandom random = new SecureRandom();
        try {
            Cipher.getInstance("ChaCha20-Poly1305");
        } catch (GeneralSecurityException e) {
            assumeNoException(e);
            return;
        }
        for (int n = 0; n < 60; n++) {
            byte[] key = SymmetricKeys.randomBytes(32, random);
            byte[] nonce = SymmetricKeys.randomBytes(12, random);
            byte[] aad = SymmetricKeys.randomBytes(random.nextInt(80), random);
            byte[] plain = SymmetricKeys.randomBytes(random.nextInt(400), random);
            Cipher jdk = Cipher.getInstance("ChaCha20-Poly1305");
            jdk.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "ChaCha20"), new IvParameterSpec(nonce));
            updateAad(jdk, aad);
            byte[] expected = jdk.doFinal(plain);
            assertArrayEquals("길이 " + plain.length, expected, new ChaCha20Poly1305().encrypt(key, nonce, aad, plain, 16));
            assertArrayEquals(plain, new ChaCha20Poly1305().decrypt(key, nonce, aad, expected, 16));
        }
    }

    /**
     * 키와 nonce 생성 유틸이 올바른 길이와 알고리즘 이름을 가지고, 매번 다른 값을 내는지 확인한다.
     */
    @Test
    public void keyGeneration() {
        JqrlSecretKey aes = SymmetricKeys.generateAesKey(null);
        JqrlSecretKey chacha = SymmetricKeys.generateChaCha20Key(new SecureRandom());
        assertEquals("AES", aes.getAlgorithm());
        assertEquals("ChaCha20", chacha.getAlgorithm());
        assertEquals(32, aes.getEncoded().length);
        assertEquals(32, chacha.getEncoded().length);
        assertFalse(aes.equals(SymmetricKeys.generateAesKey(null)));
        assertEquals(0, SymmetricKeys.randomBytes(0, null).length);
        try {
            SymmetricKeys.randomBytes(-1, null);
            fail("음수 길이는 거부해야 한다.");
        } catch (IllegalArgumentException expected) {
            assertTrue(true);
        }
    }
}
