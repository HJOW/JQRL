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
package org.duckdns.hjow.jqrl.asn1;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.junit.Assume.assumeNotNull;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Random;

import org.duckdns.hjow.jqrl.util.Bytes;
import org.duckdns.hjow.jqrl.util.Hex;
import org.junit.Test;

/**
 * {@link AlgorithmIdentifier}, {@link SubjectPublicKeyInfo}, {@link PrivateKeyInfo} 가
 * 자바 표준 키 인코딩과 호환되는지 검증하는 테스트이다.
 */
public class KeyStructureTest {

    /**
     * ML-KEM-768 의 알고리즘 OID 이다.
     */
    private static final String OID_ML_KEM_768 = "2.16.840.1.101.3.4.4.2";

    /**
     * JUnit 이 테스트 인스턴스를 만들 때 사용하는 기본 생성자이다. 직접 호출하지 않는다.
     */
    public KeyStructureTest() {
    }

    /**
     * 알고리즘 식별자가 파라미터 유무에 따라 올바르게 인코딩되고 다시 해석되는지 확인한다.
     *
     * @throws Exception 해석에 실패한 경우
     */
    @Test
    public void algorithmIdentifierRoundTrip() throws Exception {
        AlgorithmIdentifier noParams = new AlgorithmIdentifier(OID_ML_KEM_768, null);
        assertEquals("300b0609608648016503040402", Hex.encode(noParams.encode()));
        AlgorithmIdentifier parsed = AlgorithmIdentifier.parse(noParams.encode());
        assertEquals(noParams, parsed);
        assertEquals(noParams.hashCode(), parsed.hashCode());
        assertNull(parsed.getParameters());

        AlgorithmIdentifier rsa = new AlgorithmIdentifier("1.2.840.113549.1.1.1", Der.nullValue());
        assertEquals("300d06092a864886f70d0101010500", Hex.encode(rsa.encode()));
        AlgorithmIdentifier rsaParsed = AlgorithmIdentifier.parse(rsa.encode());
        assertEquals(rsa, rsaParsed);
        assertEquals("0500", Hex.encode(rsaParsed.getParameters()));
        assertFalse(noParams.equals(rsa));
        assertTrue(rsa.toString().indexOf("1.2.840.113549.1.1.1") >= 0);
    }

    /**
     * 구조가 잘못된 알고리즘 식별자를 거부하는지 확인한다.
     */
    @Test
    public void algorithmIdentifierRejectsBadStructure() {
        String[] bad = {
            "3000",                                   // OID 없음
            "30020500",                               // 첫 요소가 OID 가 아님
            "300f0609608648016503040402" + "0500" + "0500",   // 요소가 3개 (길이는 맞춤)
            "0609608648016503040402"                  // SEQUENCE 가 아님
        };
        for (int i = 0; i < bad.length; i++) {
            try {
                AlgorithmIdentifier.parse(Hex.decode(bad[i]));
                fail("거부해야 한다 : " + bad[i]);
            } catch (Asn1Exception expected) {
                // 정상
            }
        }
        try {
            AlgorithmIdentifier.parse(Hex.decode("300b0609608648016503040402" + "00"));
            fail("뒤에 남는 데이터는 거부해야 한다");
        } catch (Asn1Exception expected) {
            // 정상
        }
    }

    /**
     * ML-KEM-768 규격 크기(1184바이트)의 공개키로 만든 SPKI 헤더가 알려진 형태와 같은지 확인한다.
     *
     * @throws Exception 해석에 실패한 경우
     */
    @Test
    public void publicKeyInfoHasExpectedHeader() throws Exception {
        byte[] raw = new byte[1184];
        new Random(1L).nextBytes(raw);
        byte[] der = new SubjectPublicKeyInfo(new AlgorithmIdentifier(OID_ML_KEM_768, null), raw).encode();
        assertEquals("308204b2300b0609608648016503040402038204a100", Hex.encode(der).substring(0, 44));
        assertEquals(4 + 0x04b2, der.length);
        SubjectPublicKeyInfo parsed = SubjectPublicKeyInfo.parse(der);
        assertEquals(OID_ML_KEM_768, parsed.getAlgorithm().getOid());
        assertNull(parsed.getAlgorithm().getParameters());
        assertArrayEquals(raw, parsed.getPublicKey());
        assertArrayEquals(der, parsed.encode());
    }

    /**
     * 자바 표준 RSA 공개키의 X.509 인코딩을 해석하고 다시 인코딩하면 원본과 같은지 확인한다.
     *
     * @throws Exception 키 생성이나 해석에 실패한 경우
     */
    @Test
    public void matchesJdkRsaPublicKeyEncoding() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(1024);
        KeyPair pair = gen.generateKeyPair();
        byte[] jdk = pair.getPublic().getEncoded();
        SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.parse(jdk);
        assertEquals("1.2.840.113549.1.1.1", spki.getAlgorithm().getOid());
        assertEquals("0500", Hex.encode(spki.getAlgorithm().getParameters()));
        assertArrayEquals(jdk, spki.encode());
    }

    /**
     * 자바 표준 RSA 개인키의 PKCS#8 인코딩을 해석하고 다시 인코딩하면 원본과 같은지 확인한다.
     *
     * @throws Exception 키 생성이나 해석에 실패한 경우
     */
    @Test
    public void matchesJdkRsaPrivateKeyEncoding() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(1024);
        KeyPair pair = gen.generateKeyPair();
        byte[] jdk = pair.getPrivate().getEncoded();
        PrivateKeyInfo info = PrivateKeyInfo.parse(jdk);
        assertEquals("1.2.840.113549.1.1.1", info.getAlgorithm().getOid());
        assertArrayEquals(jdk, info.encode());
    }

    /**
     * 자바 표준 EC 키의 인코딩에서 곡선 OID 가 파라미터로 보존되는지 확인한다. EC 를 지원하지 않는 JDK 에서는 건너뛴다.
     *
     * @throws Exception 키 생성이나 해석에 실패한 경우
     */
    @Test
    public void matchesJdkEcKeyEncoding() throws Exception {
        KeyPairGenerator gen = null;
        try {
            gen = KeyPairGenerator.getInstance("EC");
            gen.initialize(256);
        } catch (java.security.GeneralSecurityException e) {
            gen = null;
        }
        assumeNotNull(gen);
        KeyPair pair = gen.generateKeyPair();
        byte[] pub = pair.getPublic().getEncoded();
        SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.parse(pub);
        assertEquals("1.2.840.10045.2.1", spki.getAlgorithm().getOid());
        assertEquals("06082a8648ce3d030107", Hex.encode(spki.getAlgorithm().getParameters()));
        assertArrayEquals(pub, spki.encode());
        byte[] priv = pair.getPrivate().getEncoded();
        PrivateKeyInfo info = PrivateKeyInfo.parse(priv);
        assertNotNull(info.getAlgorithm().getParameters());
        assertArrayEquals(priv, info.encode());
    }

    /**
     * 구조가 잘못된 SPKI 를 거부하는지 확인한다.
     */
    @Test
    public void publicKeyInfoRejectsBadStructure() {
        byte[] alg = new AlgorithmIdentifier(OID_ML_KEM_768, null).encode();
        byte[] valid = new SubjectPublicKeyInfo(new AlgorithmIdentifier(OID_ML_KEM_768, null), new byte[] {1}).encode();
        byte[][] bad = {
            new byte[0],
            Hex.decode("3000"),                                                    // 요소 없음
            Der.sequence(alg),                                                     // 공개키 없음
            Der.sequence(alg, Hex.decode("0300")),                                 // BIT STRING 내용이 비어 있음
            Der.sequence(alg, Hex.decode("030301abcd")),                           // 사용하지 않는 비트가 0 이 아님
            Der.sequence(alg, Der.octetString(new byte[] {1})),                    // BIT STRING 이 아님
            Der.sequence(alg, Der.bitString(new byte[] {1}), Der.nullValue()),     // 키 뒤에 요소가 더 있음
            Bytes.concat(valid, new byte[1])                                       // 구조 뒤에 데이터가 더 있음
        };
        for (int i = 0; i < bad.length; i++) {
            try {
                SubjectPublicKeyInfo.parse(bad[i]);
                fail("거부해야 한다 : " + i);
            } catch (Asn1Exception expected) {
                // 정상
            }
        }
    }

    /**
     * PKCS#8 version 0 과 1 의 해석, 뒤따르는 선택 요소 무시, 다른 version 과 알 수 없는 요소의 거부를 확인한다.
     *
     * @throws Exception 해석에 실패한 경우
     */
    @Test
    public void privateKeyInfoVersionsAndOptionalFields() throws Exception {
        AlgorithmIdentifier alg = new AlgorithmIdentifier(OID_ML_KEM_768, null);
        byte[] secret = {1, 2, 3, 4, 5};

        byte[] v0 = new PrivateKeyInfo(alg, secret).encode();
        assertEquals("3017020100300b0609608648016503040402" + "0405" + "0102030405", Hex.encode(v0));
        assertArrayEquals(secret, PrivateKeyInfo.parse(v0).getPrivateKey());

        byte[] v1 = Der.sequence(Der.integer(1), alg.encode(), Der.octetString(secret),
                Der.contextSpecific(0, true, Der.sequence()), Der.contextSpecific(1, false, new byte[] {0, 9, 9}));
        PrivateKeyInfo parsed = PrivateKeyInfo.parse(v1);
        assertEquals(alg, parsed.getAlgorithm());
        assertArrayEquals(secret, parsed.getPrivateKey());

        byte[] v2 = Der.sequence(Der.integer(2), alg.encode(), Der.octetString(secret));
        byte[] unknown = Der.sequence(Der.integer(0), alg.encode(), Der.octetString(secret), Der.nullValue());
        byte[] wrongOrder = Der.sequence(Der.integer(0), Der.octetString(secret), alg.encode());
        byte[][] bad = {v2, unknown, wrongOrder, Hex.decode("3000"), Bytes.concat(v0, new byte[1])};
        for (int i = 0; i < bad.length; i++) {
            try {
                PrivateKeyInfo.parse(bad[i]);
                fail("거부해야 한다 : " + i);
            } catch (Asn1Exception expected) {
                // 정상
            }
        }
    }

    /**
     * {@code toString} 이 개인키 내용을 출력하지 않는지 확인한다.
     */
    @Test
    public void privateKeyInfoToStringHidesKey() {
        byte[] secret = {(byte) 0xDE, (byte) 0xAD, (byte) 0xBE, (byte) 0xEF};
        String text = new PrivateKeyInfo(new AlgorithmIdentifier(OID_ML_KEM_768, null), secret).toString();
        assertFalse(text.toLowerCase().indexOf("deadbeef") >= 0);
        assertTrue(text.indexOf("privateKeyLength=4") >= 0);
    }

    /**
     * 생성자가 입력 배열을 복사해 보관하고, 조회할 때도 복사본을 주는지 확인한다.
     */
    @Test
    public void structuresCopyTheirArrays() {
        byte[] key = {1, 2, 3};
        SubjectPublicKeyInfo spki = new SubjectPublicKeyInfo(new AlgorithmIdentifier(OID_ML_KEM_768, null), key);
        key[0] = 9;
        assertEquals(1, spki.getPublicKey()[0]);
        spki.getPublicKey()[1] = 9;
        assertEquals(2, spki.getPublicKey()[1]);

        byte[] priv = {1, 2, 3};
        PrivateKeyInfo info = new PrivateKeyInfo(new AlgorithmIdentifier(OID_ML_KEM_768, null), priv);
        priv[0] = 9;
        assertEquals(1, info.getPrivateKey()[0]);

        byte[] params = Der.nullValue();
        AlgorithmIdentifier alg = new AlgorithmIdentifier("1.2.3", params);
        params[0] = 9;
        assertEquals(0x05, alg.getParameters()[0]);
    }
}
