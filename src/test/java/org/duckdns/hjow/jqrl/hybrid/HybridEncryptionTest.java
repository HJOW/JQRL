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
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.Charset;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;

import javax.crypto.BadPaddingException;

import org.duckdns.hjow.jqrl.kem.MlKemParameterSet;
import org.duckdns.hjow.jqrl.kem.MlKemPrivateKey;
import org.duckdns.hjow.jqrl.kem.MlKemPublicKey;
import org.duckdns.hjow.jqrl.provider.JqrlProvider;
import org.duckdns.hjow.jqrl.symmetric.TagMismatchException;
import org.duckdns.hjow.jqrl.util.Hex;
import org.junit.Test;

/**
 * 하이브리드 비대칭 암호화({@link HybridEncryption})의 형식과 동작을 검증하는 테스트이다.
 * 고정된 시험 벡터({@code src/test/resources/hybrid/vectors.txt})는 JDK 25 의 HMAC-SHA3, AES-GCM, ChaCha20-Poly1305 로
 * 이 라이브러리와 독립적으로 계산한 값이며, ML-KEM 부분은 NIST ACVP 벡터를 쓴다.
 */
public class HybridEncryptionTest {

    /**
     * 시험 벡터의 평문이다.
     */
    private static final byte[] PLAIN = ascii("hybrid encryption test vector");

    /**
     * 시험 벡터의 추가 인증 데이터이다.
     */
    private static final byte[] AAD = ascii("aad-1");

    /**
     * JUnit 이 테스트 인스턴스를 만들 때 사용하는 기본 생성자이다. 직접 호출하지 않는다.
     */
    public HybridEncryptionTest() {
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
     * 리소스 파일에서 줄을 읽어 접두어로 시작하는 첫 줄을 공백으로 나눠 돌려준다.
     *
     * @param resource 리소스 경로
     * @param prefix 줄의 접두어
     * @return 공백으로 나눈 필드
     * @throws Exception 읽지 못한 경우
     */
    private static String[] findLine(String resource, String prefix) throws Exception {
        InputStream in = HybridEncryptionTest.class.getResourceAsStream(resource);
        assertTrue(resource + " 가 없다.", in != null);
        BufferedReader reader = new BufferedReader(new InputStreamReader(in, Charset.forName("UTF-8")));
        try {
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.startsWith(prefix)) {
                    return line.split(" ");
                }
            }
        } finally {
            reader.close();
        }
        throw new IllegalStateException(prefix + " 줄이 없다.");
    }

    /**
     * ACVP 의 ML-KEM-768 벡터(ek, m, c, k, dk)로 만든 고정 메시지가 독립 계산 값과 같고, 그 메시지를 복호화할 수 있는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void knownAnswerMessages() throws Exception {
        String[] encap = findLine("/mlkem/acvp-mlkem.txt", "ENCAP ML-KEM-768 ");
        byte[] ek = Hex.decode(encap[2]);
        byte[] c = Hex.decode(encap[4]);
        byte[] k = Hex.decode(encap[5]);
        byte[] dk = Hex.decode(encap[6]);
        MlKemParameterSet set = MlKemParameterSet.ML_KEM_768;
        MlKemPrivateKey priv = new MlKemPrivateKey(set, null, dk);
        String[] ids = {"AES", "CHACHA"};
        int[] aeadIds = {HybridEncryption.AEAD_AES_256_GCM, HybridEncryption.AEAD_CHACHA20_POLY1305};
        for (int i = 0; i < ids.length; i++) {
            String expected = findLine("/hybrid/vectors.txt", ids[i] + " ")[1];
            byte[] message = HybridEncryption.seal(set, aeadIds[i], HybridEncryption.aeadOf(aeadIds[i]), ek, k, c, AAD,
                    PLAIN);
            assertEquals(ids[i], expected, Hex.encode(message));
            assertArrayEquals(ids[i], PLAIN, HybridEncryption.decrypt(priv, AAD, Hex.decode(expected)));
        }
    }

    /**
     * 모든 파라미터 셋과 두 AEAD 에서 암호화와 복호화가 왕복되고, 메시지 길이가 규격과 같은지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void roundTrip() throws Exception {
        SecureRandom random = new SecureRandom();
        MlKemParameterSet[] sets = MlKemParameterSet.values();
        int[] aeadIds = {HybridEncryption.AEAD_AES_256_GCM, HybridEncryption.AEAD_CHACHA20_POLY1305};
        int[] lengths = {0, 1, 100, 1000};
        for (int s = 0; s < sets.length; s++) {
            KeyPair pair = KeyPairGenerator.getInstance(sets[s].getName(), new JqrlProvider()).generateKeyPair();
            MlKemPublicKey pub = (MlKemPublicKey) pair.getPublic();
            MlKemPrivateKey priv = (MlKemPrivateKey) pair.getPrivate();
            for (int a = 0; a < aeadIds.length; a++) {
                for (int l = 0; l < lengths.length; l++) {
                    byte[] plain = new byte[lengths[l]];
                    random.nextBytes(plain);
                    byte[] message = HybridEncryption.encrypt(pub, aeadIds[a], AAD, plain, random);
                    assertEquals(lengths[l] + HybridEncryption.overhead(sets[s]), message.length);
                    assertEquals(1, message[0]);
                    assertEquals(sets[s].getId(), message[1]);
                    assertEquals(aeadIds[a], message[2]);
                    assertEquals(0, message[3]);
                    assertArrayEquals(plain, HybridEncryption.decrypt(priv, AAD, message));
                }
            }
        }
        assertEquals(4 + 1088 + 16, HybridEncryption.overhead(MlKemParameterSet.ML_KEM_768));
    }

    /**
     * 같은 평문도 매번 다른 메시지가 되는지, 메시지의 어느 바이트를 바꿔도 복호화가 실패하는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void tamperingAndWrongInputsAreRejected() throws Exception {
        KeyPair pair = KeyPairGenerator.getInstance("ML-KEM-512", new JqrlProvider()).generateKeyPair();
        MlKemPublicKey pub = (MlKemPublicKey) pair.getPublic();
        MlKemPrivateKey priv = (MlKemPrivateKey) pair.getPrivate();
        byte[] message = HybridEncryption.encrypt(pub, HybridEncryption.AEAD_AES_256_GCM, AAD, PLAIN, null);
        byte[] again = HybridEncryption.encrypt(pub, HybridEncryption.AEAD_AES_256_GCM, AAD, PLAIN, null);
        assertTrue(!java.util.Arrays.equals(message, again));

        int[] positions = {0, 1, 2, 3, 4, 100, 767, 768, 780, message.length - 1};
        for (int i = 0; i < positions.length; i++) {
            byte[] bad = message.clone();
            bad[positions[i]] ^= 0x01;
            expectFailure(priv, AAD, bad);
        }
        expectFailure(priv, null, message);
        expectFailure(priv, ascii("aad-2"), message);
        expectFailure(priv, AAD, java.util.Arrays.copyOf(message, message.length - 1));
        expectFailure(priv, AAD, new byte[10]);
        expectFailure(priv, AAD, null);
        KeyPair other = KeyPairGenerator.getInstance("ML-KEM-512", new JqrlProvider()).generateKeyPair();
        expectFailure((MlKemPrivateKey) other.getPrivate(), AAD, message);
        KeyPair otherSet = KeyPairGenerator.getInstance("ML-KEM-768", new JqrlProvider()).generateKeyPair();
        expectFailure((MlKemPrivateKey) otherSet.getPrivate(), AAD, message);
        try {
            HybridEncryption.encrypt(pub, 9, AAD, PLAIN, null);
            fail("알 수 없는 AEAD 번호는 거부해야 한다.");
        } catch (IllegalArgumentException expected) {
            assertTrue(true);
        }
    }

    /**
     * 복호화가 {@link TagMismatchException} 으로 실패하는지 확인한다.
     *
     * @param key 개인키
     * @param aad 추가 인증 데이터
     * @param message 메시지
     */
    private static void expectFailure(MlKemPrivateKey key, byte[] aad, byte[] message) {
        try {
            HybridEncryption.decrypt(key, aad, message);
            fail("복호화가 성공하면 안 된다.");
        } catch (BadPaddingException expected) {
            assertTrue(expected instanceof TagMismatchException);
        }
    }

    /**
     * AEAD 이름 조회를 확인한다.
     */
    @Test
    public void aeadNames() {
        assertEquals(1, HybridEncryption.aeadIdOf("AES-256-GCM"));
        assertEquals(1, HybridEncryption.aeadIdOf("aes_256_gcm"));
        assertEquals(2, HybridEncryption.aeadIdOf("ChaCha20-Poly1305"));
        assertEquals(0, HybridEncryption.aeadIdOf("AES-128-GCM"));
        assertEquals(0, HybridEncryption.aeadIdOf(null));
    }
}
