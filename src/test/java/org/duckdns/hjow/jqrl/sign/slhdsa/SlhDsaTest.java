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
package org.duckdns.hjow.jqrl.sign.slhdsa;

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
import java.security.Provider;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

import org.duckdns.hjow.jqrl.asn1.AlgorithmIdentifier;
import org.duckdns.hjow.jqrl.asn1.PrivateKeyInfo;
import org.duckdns.hjow.jqrl.provider.JqrlProvider;
import org.duckdns.hjow.jqrl.spec.NamedParameterSpec;
import org.duckdns.hjow.jqrl.spec.SignatureParameterSpec;
import org.duckdns.hjow.jqrl.util.Hex;
import org.junit.Test;

/**
 * SLH-DSA 의 파라미터 셋, 키 객체와 인코딩, JCA SPI({@code Signature}, {@code KeyPairGenerator}, {@code KeyFactory}) 를 검증하는 테스트이다.
 * 알고리즘 자체의 정확성은 {@link SlhDsaKatTest} 가 NIST 시험 벡터로 검증한다.
 * 느린 파라미터 셋(s)의 서명 왕복은 {@code -Djqrl.slow=true} 일 때만 확인한다.
 */
public class SlhDsaTest {

    /**
     * 느린 파라미터 셋(s)까지 시험할지 여부이다. {@code -Djqrl.slow=true} 로 켠다.
     */
    private static final boolean SLOW = Boolean.getBoolean("jqrl.slow");

    /**
     * 시험용 메시지이다.
     */
    private static final byte[] MESSAGE = ascii("SLH-DSA signature test message");

    /**
     * JUnit 이 테스트 인스턴스를 만들 때 사용하는 기본 생성자이다. 직접 호출하지 않는다.
     */
    public SlhDsaTest() {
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
     * 파라미터 셋의 크기와 OID, 이름 조회가 FIPS 205 와 같은지 확인한다.
     */
    @Test
    public void parameterSets() {
        SlhDsaParameterSet[] sets = SlhDsaParameterSet.values();
        assertEquals(12, sets.length);
        int[] signature = {7856, 17088, 16224, 35664, 29792, 49856, 7856, 17088, 16224, 35664, 29792, 49856};
        int[] n = {16, 16, 24, 24, 32, 32, 16, 16, 24, 24, 32, 32};
        for (int i = 0; i < sets.length; i++) {
            assertEquals(sets[i].getName(), signature[i], sets[i].getSignatureLength());
            assertEquals(2 * n[i], sets[i].getPublicKeyLength());
            assertEquals(4 * n[i], sets[i].getPrivateKeyLength());
            assertEquals("2.16.840.1.101.3.4.3." + (20 + i), sets[i].getOid());
            assertSame(sets[i], SlhDsaParameterSet.find(sets[i].getName()));
            assertSame(sets[i], SlhDsaParameterSet.find("OID." + sets[i].getOid()));
            assertEquals(sets[i].getH(), sets[i].getD() * sets[i].getHPrime());
            assertEquals(i < 6, sets[i].isSha2());
        }
        assertSame(SlhDsaParameterSet.SLH_DSA_SHAKE_192F, SlhDsaParameterSet.find("slh_dsa_shake_192f"));
        assertNull(SlhDsaParameterSet.find("SLH-DSA-SHA2-999s"));
    }

    /**
     * 모든 빠른(f) 파라미터 셋에서 서명이 검증되고, 서명, 메시지, 공개키, 컨텍스트가 바뀌면 거부하는지 확인한다.
     * 서명의 R, FORS, 하이퍼트리 영역을 각각 한 바이트씩 바꿔서 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void signVerifyAndTamperFastSets() throws Exception {
        SecureRandom random = new SecureRandom();
        SlhDsaParameterSet[] sets = SlhDsaParameterSet.values();
        for (int i = 0; i < sets.length; i++) {
            if (!SLOW && sets[i].getName().endsWith("s")) {
                continue;
            }
            SlhDsaParameterSet set = sets[i];
            byte[][] pair = SlhDsa.generateKeyPair(set, random);
            assertEquals(set.getPublicKeyLength(), pair[0].length);
            assertEquals(set.getPrivateKeyLength(), pair[1].length);
            byte[] context = ascii("ctx");
            byte[] sig = SlhDsa.sign(set, pair[1], MESSAGE, context, random);
            assertEquals(set.getName(), set.getSignatureLength(), sig.length);
            assertTrue(set.getName(), SlhDsa.verify(set, pair[0], MESSAGE, context, sig));
            assertFalse(SlhDsa.verify(set, pair[0], MESSAGE, null, sig));
            assertFalse(SlhDsa.verify(set, pair[0], ascii("different"), context, sig));
            int n = set.getN();
            int[] positions = {0, n - 1, n, n + 5, sig.length / 2, sig.length - 1};
            for (int p = 0; p < positions.length; p++) {
                byte[] bad = sig.clone();
                bad[positions[p]] ^= 0x01;
                assertFalse(set.getName() + " 서명 바이트 " + positions[p], SlhDsa.verify(set, pair[0], MESSAGE, context, bad));
            }
            assertFalse(SlhDsa.verify(set, pair[0], MESSAGE, context, java.util.Arrays.copyOf(sig, sig.length - 1)));
            assertFalse(SlhDsa.verify(set, pair[0], MESSAGE, context, new byte[0]));
            assertFalse(SlhDsa.verify(set, pair[0], MESSAGE, context, null));
            byte[][] other = SlhDsa.generateKeyPair(set, random);
            assertFalse(SlhDsa.verify(set, other[0], MESSAGE, context, sig));
            assertTrue(SlhDsa.isConsistentPrivateKey(set, pair[1]));
            byte[] corrupted = pair[1].clone();
            corrupted[4 * n - 1] ^= 1;
            assertFalse(SlhDsa.isConsistentPrivateKey(set, corrupted));
        }
    }

    /**
     * 잘못된 입력을 거부하는지 확인한다.
     */
    @Test
    public void rejectsBadInputs() {
        SlhDsaParameterSet set = SlhDsaParameterSet.SLH_DSA_SHAKE_128F;
        byte[][] pair = SlhDsa.generateKeyPair(set, null);
        try {
            SlhDsa.sign(set, pair[1], MESSAGE, new byte[256], null);
            fail("256바이트 컨텍스트는 거부해야 한다.");
        } catch (IllegalArgumentException expected) {
            assertTrue(true);
        }
        try {
            SlhDsa.sign(set, new byte[10], MESSAGE, null, null);
            fail("짧은 개인키는 거부해야 한다.");
        } catch (IllegalArgumentException expected) {
            assertTrue(true);
        }
        try {
            SlhDsa.verify(set, new byte[10], MESSAGE, null, new byte[set.getSignatureLength()]);
            fail("짧은 공개키는 거부해야 한다.");
        } catch (IllegalArgumentException expected) {
            assertTrue(true);
        }
        try {
            SlhDsa.generateKeyPairFromSeeds(set, new byte[16], new byte[15], new byte[16]);
            fail("길이가 맞지 않는 시드는 거부해야 한다.");
        } catch (IllegalArgumentException expected) {
            assertTrue(true);
        }
        try {
            SlhDsa.signInternal(set, pair[1], MESSAGE, new byte[3]);
            fail("길이가 맞지 않는 추가 무작위 값은 거부해야 한다.");
        } catch (IllegalArgumentException expected) {
            assertTrue(true);
        }
    }

    /**
     * 결정적 서명은 항상 같고 hedged 서명은 매번 다르며, 둘 다 검증되는지 확인한다.
     */
    @Test
    public void deterministicAndHedged() {
        SlhDsaParameterSet set = SlhDsaParameterSet.SLH_DSA_SHA2_128F;
        byte[][] pair = SlhDsa.generateKeyPair(set, null);
        byte[] d1 = SlhDsa.signDeterministic(set, pair[1], MESSAGE, null);
        byte[] d2 = SlhDsa.signDeterministic(set, pair[1], MESSAGE, null);
        assertArrayEquals(d1, d2);
        byte[] h1 = SlhDsa.sign(set, pair[1], MESSAGE, null, null);
        byte[] h2 = SlhDsa.sign(set, pair[1], MESSAGE, null, null);
        assertFalse(java.util.Arrays.equals(h1, h2));
        assertFalse(java.util.Arrays.equals(d1, h1));
        assertTrue(SlhDsa.verify(set, pair[0], MESSAGE, null, d1));
        assertTrue(SlhDsa.verify(set, pair[0], MESSAGE, null, h1));
        assertTrue(SlhDsa.verify(set, pair[0], MESSAGE, null, h2));
    }

    /**
     * 키 생성이 시드에 대해 결정적이고, 키 안의 공개키가 개인키 뒷부분과 같은지 확인한다.
     */
    @Test
    public void keyGenerationIsDeterministic() {
        SlhDsaParameterSet set = SlhDsaParameterSet.SLH_DSA_SHAKE_192F;
        byte[] a = new byte[24];
        byte[] b = new byte[24];
        byte[] c = new byte[24];
        for (int i = 0; i < 24; i++) {
            a[i] = (byte) i;
            b[i] = (byte) (i + 30);
            c[i] = (byte) (i + 60);
        }
        byte[][] first = SlhDsa.generateKeyPairFromSeeds(set, a, b, c);
        byte[][] second = SlhDsa.generateKeyPairFromSeeds(set, a, b, c);
        assertArrayEquals(first[0], second[0]);
        assertArrayEquals(first[1], second[1]);
        assertArrayEquals(c, java.util.Arrays.copyOfRange(first[0], 0, 24));
        assertArrayEquals(first[0], java.util.Arrays.copyOfRange(first[1], 48, 96));
        a[0] ^= 1;
        assertFalse(java.util.Arrays.equals(first[0], SlhDsa.generateKeyPairFromSeeds(set, a, b, c)[0]));
    }

    /**
     * Provider 의 {@code Signature} 로 사전 해시, 컨텍스트, 결정적 서명 옵션이 동작하는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void preHashAndOptionsThroughSignatureEngine() throws Exception {
        Provider provider = new JqrlProvider();
        KeyPair pair = KeyPairGenerator.getInstance("SLH-DSA-SHA2-128f", provider).generateKeyPair();
        String[] hashes = {"SHA-256", "SHA-512", "SHA3-256", "SHAKE128", "SHAKE256"};
        for (int i = 0; i < hashes.length; i++) {
            byte[] sig = sign(provider, pair, SignatureParameterSpec.preHashed(hashes[i]), MESSAGE);
            assertTrue(hashes[i], verify(provider, pair, SignatureParameterSpec.preHashed(hashes[i]), MESSAGE, sig));
            assertFalse(verify(provider, pair, SignatureParameterSpec.preHashed("SHA-384"), MESSAGE, sig));
            assertFalse(verify(provider, pair, SignatureParameterSpec.withContext(null), MESSAGE, sig));
        }
        SignatureParameterSpec ctx = new SignatureParameterSpec(ascii("c1"), true, null);
        byte[] first = sign(provider, pair, ctx, MESSAGE);
        byte[] second = sign(provider, pair, ctx, MESSAGE);
        assertArrayEquals(first, second);
        assertTrue(verify(provider, pair, ctx, MESSAGE, first));
        assertFalse(verify(provider, pair, SignatureParameterSpec.withContext(ascii("c2")), MESSAGE, first));
    }

    /**
     * Provider 의 {@code Signature} 로 서명한다.
     *
     * @param provider Provider
     * @param pair 키 쌍
     * @param spec 서명 옵션
     * @param message 메시지
     * @return 서명
     * @throws Exception 서명에 실패한 경우
     */
    private static byte[] sign(Provider provider, KeyPair pair, SignatureParameterSpec spec, byte[] message) throws Exception {
        Signature signer = Signature.getInstance("SLH-DSA-SHA2-128f", provider);
        signer.initSign(pair.getPrivate());
        signer.setParameter(spec);
        signer.update(message);
        return signer.sign();
    }

    /**
     * Provider 의 {@code Signature} 로 검증한다.
     *
     * @param provider Provider
     * @param pair 키 쌍
     * @param spec 서명 옵션
     * @param message 메시지
     * @param signature 서명
     * @return 올바른 서명이면 {@code true}
     * @throws Exception 검증에 실패한 경우
     */
    private static boolean verify(Provider provider, KeyPair pair, SignatureParameterSpec spec, byte[] message,
            byte[] signature) throws Exception {
        Signature verifier = Signature.getInstance("SLH-DSA-SHA2-128f", provider);
        verifier.initVerify(pair.getPublic());
        verifier.setParameter(spec);
        verifier.update(message);
        return verifier.verify(signature);
    }

    /**
     * 모든 이름과 OID 로 {@code Signature}, {@code KeyPairGenerator} 를 꺼낼 수 있고, 잘못된 사용을 거부하는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void providerLookupAndMisuse() throws Exception {
        Provider provider = new JqrlProvider();
        SlhDsaParameterSet[] sets = SlhDsaParameterSet.values();
        for (int i = 0; i < sets.length; i++) {
            assertNotNull(Signature.getInstance(sets[i].getName(), provider));
            assertNotNull(Signature.getInstance("OID." + sets[i].getOid(), provider));
            assertNotNull(KeyFactory.getInstance(sets[i].getOid(), provider));
            assertNotNull(KeyPairGenerator.getInstance(sets[i].getName(), provider));
        }
        KeyPair f128 = KeyPairGenerator.getInstance("SLH-DSA-SHAKE-128f", provider).generateKeyPair();
        Signature generic = Signature.getInstance("SLH-DSA", provider);
        generic.initSign(f128.getPrivate());
        generic.update(MESSAGE);
        byte[] sig = generic.sign();
        generic.initVerify(f128.getPublic());
        generic.update(MESSAGE);
        assertTrue(generic.verify(sig));
        generic.update(MESSAGE);
        assertFalse(generic.verify(new byte[5]));

        Signature fixed = Signature.getInstance("SLH-DSA-SHA2-128f", provider);
        try {
            fixed.initSign(f128.getPrivate());
            fail("다른 셋의 키는 거부해야 한다.");
        } catch (InvalidKeyException expected) {
            assertTrue(true);
        }
        try {
            fixed.setParameter(new NamedParameterSpec("x"));
            fail("지원하지 않는 명세는 거부해야 한다.");
        } catch (InvalidAlgorithmParameterException expected) {
            assertTrue(true);
        }
        try {
            fixed.setParameter(SignatureParameterSpec.preHashed("MD5"));
            fail("지원하지 않는 사전 해시는 거부해야 한다.");
        } catch (InvalidAlgorithmParameterException expected) {
            assertTrue(true);
        }
        try {
            Signature fresh = Signature.getInstance("SLH-DSA-SHA2-128f", provider);
            fresh.update(MESSAGE);
            fail("초기화 전에는 쓸 수 없다.");
        } catch (SignatureException expected) {
            assertTrue(true);
        }
    }

    /**
     * 키 인코딩이 규격 형식과 같은지, 원시 형식의 개인키도 읽는지, 소거가 동작하는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void keyEncodings() throws Exception {
        Provider provider = new JqrlProvider();
        SlhDsaParameterSet set = SlhDsaParameterSet.SLH_DSA_SHA2_128F;
        KeyPair pair = KeyPairGenerator.getInstance(set.getName(), provider).generateKeyPair();
        SlhDsaPublicKey pub = (SlhDsaPublicKey) pair.getPublic();
        SlhDsaPrivateKey priv = (SlhDsaPrivateKey) pair.getPrivate();
        assertEquals("X.509", pub.getFormat());
        assertEquals("PKCS#8", priv.getFormat());
        assertEquals(set.getOid(), "2.16.840.1.101.3.4.3.21");
        assertEquals("3030300b0609608648016503040315032100", Hex.encode(pub.getEncoded(), 0, 18));
        assertEquals(50, pub.getEncoded().length);
        assertEquals("3054020100300b06096086480165030403150442" + "0440", Hex.encode(priv.getEncoded(), 0, 22));
        assertEquals(86, priv.getEncoded().length);
        assertEquals(pub, priv.derivePublicKey());
        assertEquals(pub, SlhDsaPublicKey.decode(pub.getEncoded()));
        SlhDsaPrivateKey decoded = SlhDsaPrivateKey.decode(priv.getEncoded());
        assertEquals(priv, decoded);
        assertArrayEquals(priv.getRawKey(), decoded.getRawKey());
        assertEquals(64, priv.getRawKey().length);

        byte[] raw = priv.getRawKey();
        byte[] bare = new PrivateKeyInfo(new AlgorithmIdentifier(set.getOid(), null), raw).encode();
        assertEquals(priv, SlhDsaPrivateKey.decode(bare));
        assertTrue(priv.toString().indexOf(Hex.encode(raw)) < 0);
        try {
            SlhDsaPrivateKey.decode(new PrivateKeyInfo(new AlgorithmIdentifier("1.2.840.113549.1.1.1", null), raw).encode());
            fail("SLH-DSA 가 아닌 키는 거부해야 한다.");
        } catch (InvalidKeySpecException expected) {
            assertTrue(true);
        }
        try {
            SlhDsaPublicKey.decode(new byte[] {1, 2, 3});
            fail("잘못된 인코딩은 거부해야 한다.");
        } catch (InvalidKeySpecException expected) {
            assertTrue(true);
        }
        try {
            new SlhDsaPrivateKey(set, new byte[10]);
            fail("짧은 개인키는 거부해야 한다.");
        } catch (IllegalArgumentException expected) {
            assertTrue(true);
        }
        priv.destroy();
        priv.destroy();
        assertTrue(priv.isDestroyed());
        try {
            priv.getRawKey();
            fail("소거된 키는 쓸 수 없어야 한다.");
        } catch (IllegalStateException expected) {
            assertTrue(true);
        }
    }

    /**
     * 키 팩토리와 키 쌍 생성기의 이름, 변환, 고정 제한이 동작하는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void keyFactoryAndGeneratorBehavior() throws Exception {
        Provider provider = new JqrlProvider();
        KeyPairGenerator any = KeyPairGenerator.getInstance("SLH-DSA", provider);
        any.initialize(new NamedParameterSpec("SLH-DSA-SHAKE-128f"));
        KeyPair pair = any.generateKeyPair();
        assertEquals("SLH-DSA-SHAKE-128f", pair.getPublic().getAlgorithm());
        KeyFactory factory = KeyFactory.getInstance("SLH-DSA", provider);
        assertEquals(pair.getPublic(), factory.generatePublic(new X509EncodedKeySpec(pair.getPublic().getEncoded())));
        assertEquals(pair.getPrivate(), factory.generatePrivate(new PKCS8EncodedKeySpec(pair.getPrivate().getEncoded())));
        assertArrayEquals(pair.getPublic().getEncoded(),
                factory.getKeySpec(pair.getPublic(), X509EncodedKeySpec.class).getEncoded());
        try {
            KeyFactory.getInstance("SLH-DSA-SHA2-128f", provider).generatePublic(new X509EncodedKeySpec(pair.getPublic().getEncoded()));
            fail("고정 팩토리는 다른 셋을 거부해야 한다.");
        } catch (InvalidKeySpecException expected) {
            assertTrue(true);
        }
        try {
            KeyPairGenerator.getInstance("SLH-DSA-SHA2-128f", provider).initialize(new NamedParameterSpec("SLH-DSA-SHA2-256f"));
            fail("고정 생성기는 다른 셋을 거부해야 한다.");
        } catch (InvalidAlgorithmParameterException expected) {
            assertTrue(true);
        }
        try {
            any.initialize(256);
            fail("키 크기 방식은 지원하지 않는다.");
        } catch (java.security.InvalidParameterException expected) {
            assertTrue(true);
        }
    }

    /**
     * 느린 파라미터 셋(s)의 서명 왕복을 확인한다. {@code -Djqrl.slow=true} 가 아니면 건너뛴다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void slowSetsRoundTrip() throws Exception {
        org.junit.Assume.assumeTrue("느린 시험은 -Djqrl.slow=true 일 때만 실행한다.", SLOW);
        Provider provider = new JqrlProvider();
        String[] names = {"SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-192s", "SLH-DSA-SHA2-256s"};
        for (int i = 0; i < names.length; i++) {
            KeyPair pair = KeyPairGenerator.getInstance(names[i], provider).generateKeyPair();
            Signature signer = Signature.getInstance(names[i], provider);
            signer.initSign(pair.getPrivate());
            signer.update(MESSAGE);
            byte[] sig = signer.sign();
            Signature verifier = Signature.getInstance(names[i], provider);
            verifier.initVerify(pair.getPublic());
            verifier.update(MESSAGE);
            assertTrue(names[i], verifier.verify(sig));
        }
    }
}
