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
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

import javax.crypto.SecretKey;

import org.duckdns.hjow.jqrl.asn1.AlgorithmIdentifier;
import org.duckdns.hjow.jqrl.asn1.Der;
import org.duckdns.hjow.jqrl.asn1.PrivateKeyInfo;
import org.duckdns.hjow.jqrl.key.JqrlPublicKey;
import org.duckdns.hjow.jqrl.provider.JqrlProvider;
import org.duckdns.hjow.jqrl.spec.NamedParameterSpec;
import org.duckdns.hjow.jqrl.util.Hex;
import org.junit.Test;

/**
 * ML-KEM 의 키 객체, 인코딩, JCA SPI, {@link JqrlKem} API 를 검증하는 테스트이다.
 * 알고리즘 자체의 정확성은 {@link MlKemKatTest} 가 NIST 시험 벡터로 검증한다.
 */
public class MlKemTest {

    /**
     * JUnit 이 테스트 인스턴스를 만들 때 사용하는 기본 생성자이다. 직접 호출하지 않는다.
     */
    public MlKemTest() {
    }

    /**
     * 모든 파라미터 셋에서 키 생성, 캡슐화, 역캡슐화가 왕복되고 길이가 규격과 같은지 확인한다.
     */
    @Test
    public void roundTripAllParameterSets() {
        SecureRandom random = new SecureRandom();
        int[] ek = {800, 1184, 1568};
        int[] dk = {1632, 2400, 3168};
        int[] ct = {768, 1088, 1568};
        MlKemParameterSet[] sets = MlKemParameterSet.values();
        for (int i = 0; i < sets.length; i++) {
            byte[][] pair = MlKem.generateKeyPair(sets[i], random);
            assertEquals(ek[i], pair[0].length);
            assertEquals(dk[i], pair[1].length);
            assertEquals(ek[i], sets[i].getEncapsulationKeyLength());
            assertEquals(dk[i], sets[i].getDecapsulationKeyLength());
            assertEquals(ct[i], sets[i].getCiphertextLength());
            byte[][] enc = MlKem.encapsulate(sets[i], pair[0], random);
            assertEquals(32, enc[0].length);
            assertEquals(ct[i], enc[1].length);
            assertArrayEquals(sets[i].getName(), enc[0], MlKem.decapsulate(sets[i], pair[1], enc[1]));
        }
    }

    /**
     * 변조된 암호문은 예외가 아니라 매번 같은 가짜 비밀을 내고, 그 비밀은 진짜와 다른지 확인한다. (암묵적 거부)
     */
    @Test
    public void tamperedCiphertextGivesImplicitRejection() {
        SecureRandom random = new SecureRandom();
        MlKemParameterSet set = MlKemParameterSet.ML_KEM_768;
        byte[][] pair = MlKem.generateKeyPair(set, random);
        byte[][] enc = MlKem.encapsulate(set, pair[0], random);
        byte[] bad = enc[1].clone();
        bad[100] ^= 0x01;
        byte[] first = MlKem.decapsulate(set, pair[1], bad);
        byte[] second = MlKem.decapsulate(set, pair[1], bad);
        assertEquals(32, first.length);
        assertArrayEquals(first, second);
        assertFalse(java.util.Arrays.equals(enc[0], first));
        byte[] other = enc[1].clone();
        other[101] ^= 0x01;
        assertFalse(java.util.Arrays.equals(first, MlKem.decapsulate(set, pair[1], other)));
    }

    /**
     * 같은 시드는 같은 키를, 다른 시드는 다른 키를 만들고, 잘못된 입력은 거부하는지 확인한다.
     */
    @Test
    public void seedAndInputValidation() {
        MlKemParameterSet set = MlKemParameterSet.ML_KEM_512;
        byte[] seed = new byte[64];
        for (int i = 0; i < 64; i++) {
            seed[i] = (byte) i;
        }
        byte[][] a = MlKem.generateKeyPairFromSeed(set, seed);
        byte[][] b = MlKem.generateKeyPairFromSeed(set, seed);
        assertArrayEquals(a[0], b[0]);
        assertArrayEquals(a[1], b[1]);
        seed[0] ^= 1;
        assertFalse(java.util.Arrays.equals(a[0], MlKem.generateKeyPairFromSeed(set, seed)[0]));
        assertArrayEquals(a[0], MlKem.encapsulationKeyOf(set, a[1]));

        expectIllegalArgument(set, new byte[63], null, null);
        expectIllegalArgument(set, null, new byte[10], null);
        byte[] outOfRange = a[0].clone();
        outOfRange[0] = (byte) 0xff;
        outOfRange[1] = (byte) 0x0f;
        assertFalse(MlKem.isValidEncapsulationKey(set, outOfRange));
        expectIllegalArgument(set, null, outOfRange, null);
        byte[] shortCt = new byte[set.getCiphertextLength() - 1];
        try {
            MlKem.decapsulate(set, a[1], shortCt);
            fail("짧은 암호문은 거부해야 한다.");
        } catch (IllegalArgumentException expected) {
            assertTrue(true);
        }
        byte[] badDk = a[1].clone();
        badDk[badDk.length - 40] ^= 1;
        assertFalse(MlKem.isValidDecapsulationKey(set, badDk));
        try {
            MlKem.decapsulate(set, badDk, new byte[set.getCiphertextLength()]);
            fail("해시가 맞지 않는 역캡슐화 키는 거부해야 한다.");
        } catch (IllegalArgumentException expected) {
            assertTrue(true);
        }
    }

    /**
     * 잘못된 입력으로 연산했을 때 {@link IllegalArgumentException} 이 나는지 확인한다.
     *
     * @param set 파라미터 셋
     * @param seed 키 생성 시드 ({@code null} 이면 건너뜀)
     * @param encapsulationKey 캡슐화 키 ({@code null} 이면 건너뜀)
     * @param m 캡슐화 난수 ({@code null} 이면 32바이트 0 을 쓴다)
     */
    private static void expectIllegalArgument(MlKemParameterSet set, byte[] seed, byte[] encapsulationKey, byte[] m) {
        try {
            if (seed != null) {
                MlKem.generateKeyPairFromSeed(set, seed);
            } else {
                MlKem.encapsulateInternal(set, encapsulationKey, m == null ? new byte[32] : m);
            }
            fail("잘못된 입력은 거부해야 한다.");
        } catch (IllegalArgumentException expected) {
            assertTrue(true);
        }
    }

    /**
     * 키 인코딩이 규격 형식(X.509 알고리즘 식별자, PKCS#8 확장 키 형식과 시드 형식)과 같은지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void keyEncodings() throws Exception {
        MlKemParameterSet set = MlKemParameterSet.ML_KEM_768;
        MlKemPrivateKey priv = new MlKemPrivateKey(set, seedOf(7), null);
        MlKemPublicKey pub = priv.derivePublicKey();
        assertEquals("ML-KEM-768", pub.getAlgorithm());
        assertEquals("X.509", pub.getFormat());
        assertEquals("PKCS#8", priv.getFormat());
        assertEquals("308204b2300b0609608648016503040402038204a100",
                Hex.encode(pub.getEncoded(), 0, 22));
        assertEquals(22 + 1184, pub.getEncoded().length);
        // 기본 인코딩은 확장 키 형식이다. (JDK 24 이상이 만드는 형식과 같다.)
        assertEquals("30820978020100300b060960864801650304040204820964" + "04820960", Hex.encode(priv.getEncoded(), 0, 28));
        assertEquals(2428, priv.getEncoded().length);
        byte[] seedForm = priv.encodeSeedForm();
        assertEquals("3054020100300b06096086480165030404020442" + "8040", Hex.encode(seedForm, 0, 22));
        assertEquals(86, seedForm.length);
        assertArrayEquals(seedOf(7), priv.getSeed());
        assertArrayEquals(pub.getRawKey(), MlKem.encapsulationKeyOf(set, priv.getDecapsulationKey()));
        assertTrue(priv.toString().indexOf(Hex.encode(seedOf(7))) < 0);

        MlKemPublicKey pub2 = MlKemPublicKey.decode(pub.getEncoded());
        assertEquals(pub, pub2);
        assertSame(set, pub2.getParameterSet());
        MlKemPrivateKey priv2 = MlKemPrivateKey.decode(priv.getEncoded());
        assertEquals(priv, priv2);
        assertNull(priv2.getSeed());
        assertArrayEquals(priv.getDecapsulationKey(), priv2.getDecapsulationKey());
        MlKemPrivateKey priv3 = MlKemPrivateKey.decode(seedForm);
        assertEquals(priv, priv3);
        assertArrayEquals(seedOf(7), priv3.getSeed());
    }

    /**
     * 세 가지 개인키 형식(확장 키, 시드, both)을 모두 읽을 수 있고, 서로 맞지 않는 것은 거부하는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void privateKeyFormats() throws Exception {
        MlKemParameterSet set = MlKemParameterSet.ML_KEM_512;
        byte[] seed = seedOf(3);
        byte[] dk = MlKem.generateKeyPairFromSeed(set, seed)[1];
        MlKemPrivateKey fromSeed = new MlKemPrivateKey(set, seed, null);

        MlKemPrivateKey expandedOnly = new MlKemPrivateKey(set, null, dk);
        assertNull(expandedOnly.getSeed());
        assertEquals(fromSeed, expandedOnly);
        try {
            expandedOnly.encodeSeedForm();
            fail("시드를 모르는 키는 시드 형식을 만들 수 없다.");
        } catch (IllegalStateException expected) {
            assertTrue(true);
        }
        MlKemPrivateKey decoded = MlKemPrivateKey.decode(expandedOnly.getEncoded());
        assertArrayEquals(dk, decoded.getDecapsulationKey());
        assertEquals(fromSeed.derivePublicKey(), decoded.derivePublicKey());

        byte[] bothForm = fromSeed.encodeBothForm();
        MlKemPrivateKey fromBoth = MlKemPrivateKey.decode(bothForm);
        assertArrayEquals(seed, fromBoth.getSeed());
        assertEquals(fromSeed, fromBoth);

        byte[] otherSeed = seedOf(4);
        byte[] mismatch = Der.sequence(Der.octetString(otherSeed), Der.octetString(dk));
        try {
            MlKemPrivateKey.decode(new PrivateKeyInfo(new AlgorithmIdentifier(set.getOid(), null), mismatch).encode());
            fail("서로 맞지 않는 시드와 확장 키는 거부해야 한다.");
        } catch (InvalidKeySpecException expected) {
            assertTrue(true);
        }
        try {
            MlKemPrivateKey.decode(new PrivateKeyInfo(new AlgorithmIdentifier(set.getOid(), null),
                    Der.octetString(new byte[10])).encode());
            fail("길이가 맞지 않는 확장 키는 거부해야 한다.");
        } catch (InvalidKeySpecException expected) {
            assertTrue(true);
        }
        try {
            MlKemPrivateKey.decode(new PrivateKeyInfo(new AlgorithmIdentifier("1.2.840.113549.1.1.1", null),
                    Der.octetString(dk)).encode());
            fail("ML-KEM 이 아닌 키는 거부해야 한다.");
        } catch (InvalidKeySpecException expected) {
            assertTrue(true);
        }
        try {
            MlKemPublicKey.decode(new byte[] {1, 2, 3});
            fail("잘못된 인코딩은 거부해야 한다.");
        } catch (InvalidKeySpecException expected) {
            assertTrue(true);
        }
    }

    /**
     * 시드 배열을 만든다. 바이트 {@code i} 가 {@code i + base} 이다.
     *
     * @param base 시작 값
     * @return 64바이트 시드
     */
    private static byte[] seedOf(int base) {
        byte[] seed = new byte[64];
        for (int i = 0; i < 64; i++) {
            seed[i] = (byte) (i + base);
        }
        return seed;
    }

    /**
     * 소거한 개인키는 쓸 수 없고, 소거해도 이미 복사해 간 값에는 영향이 없는지 확인한다.
     */
    @Test
    public void destroyPrivateKey() {
        MlKemPrivateKey priv = new MlKemPrivateKey(MlKemParameterSet.ML_KEM_768, seedOf(1), null);
        byte[] dk = priv.getDecapsulationKey();
        assertFalse(priv.isDestroyed());
        priv.destroy();
        priv.destroy();
        assertTrue(priv.isDestroyed());
        assertEquals(2400, dk.length);
        try {
            priv.getDecapsulationKey();
            fail("소거된 키는 쓸 수 없어야 한다.");
        } catch (IllegalStateException expected) {
            assertTrue(true);
        }
        try {
            priv.getSeed();
            fail("소거된 키는 쓸 수 없어야 한다.");
        } catch (IllegalStateException expected) {
            assertTrue(true);
        }
    }

    /**
     * Provider 를 통해 키 쌍 생성기와 키 팩토리가 이름, 별칭, OID 로 동작하는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void providerKeyPairGeneratorAndKeyFactory() throws Exception {
        Provider provider = new JqrlProvider();
        String[] names = {"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"};
        String[] oids = {"2.16.840.1.101.3.4.4.1", "2.16.840.1.101.3.4.4.2", "2.16.840.1.101.3.4.4.3"};
        for (int i = 0; i < names.length; i++) {
            KeyPairGenerator gen = KeyPairGenerator.getInstance(names[i], provider);
            KeyPair pair = gen.generateKeyPair();
            assertEquals(names[i], pair.getPublic().getAlgorithm());
            assertSame(MlKemParameterSet.find(names[i]), ((MlKemPublicKey) pair.getPublic()).getParameterSet());
            KeyFactory factory = KeyFactory.getInstance(names[i], provider);
            assertEquals(pair.getPublic(), factory.generatePublic(new X509EncodedKeySpec(pair.getPublic().getEncoded())));
            assertEquals(pair.getPrivate(), factory.generatePrivate(new PKCS8EncodedKeySpec(pair.getPrivate().getEncoded())));
            X509EncodedKeySpec x509 = factory.getKeySpec(pair.getPublic(), X509EncodedKeySpec.class);
            assertArrayEquals(pair.getPublic().getEncoded(), x509.getEncoded());
            PKCS8EncodedKeySpec pkcs8 = factory.getKeySpec(pair.getPrivate(), PKCS8EncodedKeySpec.class);
            assertArrayEquals(pair.getPrivate().getEncoded(), pkcs8.getEncoded());
            assertEquals(names[i], KeyPairGenerator.getInstance(oids[i], provider).generateKeyPair().getPublic().getAlgorithm());
            assertNotNull(KeyFactory.getInstance("OID." + oids[i], provider));
        }
    }

    /**
     * 범용 생성기가 기본값(768)과 지정한 셋을 쓰고, 고정 생성기와 팩토리가 다른 셋을 거부하는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void genericGeneratorAndFixedRestrictions() throws Exception {
        Provider provider = new JqrlProvider();
        KeyPairGenerator any = KeyPairGenerator.getInstance("ML-KEM", provider);
        assertEquals("ML-KEM-768", any.generateKeyPair().getPublic().getAlgorithm());
        any.initialize(new NamedParameterSpec("ML-KEM-1024"));
        assertEquals("ML-KEM-1024", any.generateKeyPair().getPublic().getAlgorithm());
        any.initialize(new NamedParameterSpec("ml-kem-512"), new SecureRandom());
        assertEquals("ML-KEM-512", any.generateKeyPair().getPublic().getAlgorithm());
        try {
            any.initialize(new NamedParameterSpec("ML-KEM-9999"));
            fail("알 수 없는 셋은 거부해야 한다.");
        } catch (InvalidAlgorithmParameterException expected) {
            assertTrue(true);
        }
        try {
            any.initialize(768);
            fail("키 크기 방식은 지원하지 않는다.");
        } catch (java.security.InvalidParameterException expected) {
            assertTrue(true);
        }
        KeyPairGenerator fixed = KeyPairGenerator.getInstance("ML-KEM-512", provider);
        try {
            fixed.initialize(new NamedParameterSpec("ML-KEM-768"));
            fail("고정 생성기는 다른 셋을 거부해야 한다.");
        } catch (InvalidAlgorithmParameterException expected) {
            assertTrue(true);
        }
        KeyPair p1024 = KeyPairGenerator.getInstance("ML-KEM-1024", provider).generateKeyPair();
        try {
            KeyFactory.getInstance("ML-KEM-512", provider).generatePublic(new X509EncodedKeySpec(p1024.getPublic().getEncoded()));
            fail("고정 팩토리는 다른 셋을 거부해야 한다.");
        } catch (InvalidKeySpecException expected) {
            assertTrue(true);
        }
        KeyFactory generic = KeyFactory.getInstance("ML-KEM", provider);
        assertEquals(p1024.getPublic(), generic.generatePublic(new X509EncodedKeySpec(p1024.getPublic().getEncoded())));
        try {
            generic.generatePublic(new PKCS8EncodedKeySpec(p1024.getPrivate().getEncoded()));
            fail("명세 종류가 다르면 거부해야 한다.");
        } catch (InvalidKeySpecException expected) {
            assertTrue(true);
        }
    }

    /**
     * 다른 구현이 만든 것처럼 X.509 인코딩만 가진 키도 키 팩토리로 바꾸고 {@link JqrlKem} 에서 쓸 수 있는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void foreignKeysAreTranslated() throws Exception {
        KeyPair pair = KeyPairGenerator.getInstance("ML-KEM-768", new JqrlProvider()).generateKeyPair();
        JqrlPublicKey foreign = new JqrlPublicKey("SomeOtherImpl", "X.509", pair.getPublic().getEncoded());
        KeyFactory factory = KeyFactory.getInstance("ML-KEM", new JqrlProvider());
        assertEquals(pair.getPublic(), factory.translateKey(foreign));
        JqrlKem.Encapsulated e = JqrlKem.getInstance("ML-KEM").newEncapsulator(foreign).encapsulate();
        SecretKey k = JqrlKem.getInstance("ML-KEM-768").newDecapsulator(pair.getPrivate()).decapsulate(e.encapsulation());
        assertArrayEquals(e.key().getEncoded(), k.getEncoded());
    }

    /**
     * {@link JqrlKem} 이 공유 비밀 전체와 일부를 정확히 주고받고, 잘못된 사용을 거부하는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void jqrlKemApi() throws Exception {
        KeyPair pair = KeyPairGenerator.getInstance("ML-KEM-1024", new JqrlProvider()).generateKeyPair();
        JqrlKem kem = JqrlKem.getInstance("ML-KEM-1024");
        assertEquals("ML-KEM-1024", kem.getAlgorithm());
        JqrlKem.Encapsulator encapsulator = kem.newEncapsulator(pair.getPublic());
        JqrlKem.Decapsulator decapsulator = kem.newDecapsulator(pair.getPrivate());
        assertEquals(32, encapsulator.secretSize());
        assertEquals(1568, encapsulator.encapsulationSize());
        assertEquals(1568, decapsulator.encapsulationSize());

        JqrlKem.Encapsulated full = encapsulator.encapsulate();
        assertEquals("Generic", full.key().getAlgorithm());
        assertEquals(32, full.key().getEncoded().length);
        assertNull(full.params());
        assertArrayEquals(full.key().getEncoded(), decapsulator.decapsulate(full.encapsulation()).getEncoded());

        JqrlKem.Encapsulated part = encapsulator.encapsulate(8, 24, "AES");
        assertEquals("AES", part.key().getAlgorithm());
        assertEquals(16, part.key().getEncoded().length);
        assertArrayEquals(part.key().getEncoded(), decapsulator.decapsulate(part.encapsulation(), 8, 24, "AES").getEncoded());

        try {
            decapsulator.decapsulate(new byte[10]);
            fail("길이가 맞지 않는 메시지는 거부해야 한다.");
        } catch (DecapsulateException expected) {
            assertTrue(true);
        }
        try {
            encapsulator.encapsulate(5, 5, "AES");
            fail("빈 구간은 거부해야 한다.");
        } catch (IndexOutOfBoundsException expected) {
            assertTrue(true);
        }
        try {
            encapsulator.encapsulate(0, 33, "AES");
            fail("범위를 벗어난 구간은 거부해야 한다.");
        } catch (IndexOutOfBoundsException expected) {
            assertTrue(true);
        }
        try {
            JqrlKem.getInstance("ML-KEM-512").newEncapsulator(pair.getPublic());
            fail("다른 셋의 키는 거부해야 한다.");
        } catch (InvalidKeyException expected) {
            assertTrue(true);
        }
        try {
            JqrlKem.getInstance("RSA");
            fail("지원하지 않는 이름은 거부해야 한다.");
        } catch (NoSuchAlgorithmException expected) {
            assertTrue(true);
        }
        try {
            kem.newEncapsulator(null);
            fail("null 키는 거부해야 한다.");
        } catch (InvalidKeyException expected) {
            assertTrue(true);
        }
    }

    /**
     * 파라미터 셋의 이름, OID 조회가 대소문자와 구분 기호에 상관없이 동작하는지 확인한다.
     */
    @Test
    public void parameterSetLookup() {
        assertSame(MlKemParameterSet.ML_KEM_768, MlKemParameterSet.find("ml_kem_768"));
        assertSame(MlKemParameterSet.ML_KEM_512, MlKemParameterSet.find("MLKEM512"));
        assertSame(MlKemParameterSet.ML_KEM_1024, MlKemParameterSet.find("OID.2.16.840.1.101.3.4.4.3"));
        assertSame(MlKemParameterSet.ML_KEM_768, MlKemParameterSet.findById(2));
        assertNull(MlKemParameterSet.find("ML-KEM-2048"));
        assertNull(MlKemParameterSet.find(null));
        assertNull(MlKemParameterSet.findById(0));
    }
}
