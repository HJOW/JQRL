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
package org.duckdns.hjow.jqrl.sign.mldsa;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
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
import org.duckdns.hjow.jqrl.asn1.Der;
import org.duckdns.hjow.jqrl.asn1.PrivateKeyInfo;
import org.duckdns.hjow.jqrl.provider.JqrlProvider;
import org.duckdns.hjow.jqrl.spec.NamedParameterSpec;
import org.duckdns.hjow.jqrl.spec.SignatureParameterSpec;
import org.duckdns.hjow.jqrl.util.Hex;
import org.junit.Test;

/**
 * ML-DSA 의 산술, 키 객체와 인코딩, JCA SPI({@code Signature}, {@code KeyPairGenerator}, {@code KeyFactory}) 를 검증하는 테스트이다.
 * 알고리즘 자체의 정확성은 {@link MlDsaKatTest} 가 NIST 시험 벡터로 검증한다.
 */
public class MlDsaTest {

    /**
     * 시험용 메시지이다.
     */
    private static final byte[] MESSAGE = ascii("ML-DSA signature test message");

    /**
     * JUnit 이 테스트 인스턴스를 만들 때 사용하는 기본 생성자이다. 직접 호출하지 않는다.
     */
    public MlDsaTest() {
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
     * 시드 배열을 만든다. 바이트 {@code i} 가 {@code i + base} 이다.
     *
     * @param base 시작 값
     * @return 32바이트 시드
     */
    private static byte[] seedOf(int base) {
        byte[] seed = new byte[32];
        for (int i = 0; i < 32; i++) {
            seed[i] = (byte) (i + base);
        }
        return seed;
    }

    /**
     * Barrett 환원이 {@code %} 연산과 같은 결과를 내는지 경계값과 무작위 값으로 확인한다.
     */
    @Test
    public void reduceMatchesModulo() {
        final long q = 8380417L;
        long[] edges = {0, 1, q - 1, q, q + 1, 2 * q - 1, 2 * q, 3 * q + 5, (1L << 46) - 1, (1L << 45) + 12345, (q - 1) * (q - 1)};
        for (int i = 0; i < edges.length; i++) {
            assertEquals("edge " + edges[i], (int) (edges[i] % q), MlDsa.reduce(edges[i]));
        }
        SecureRandom random = new SecureRandom();
        for (int i = 0; i < 300000; i++) {
            long x = random.nextLong() & ((1L << 46) - 1);
            assertEquals((int) (x % q), MlDsa.reduce(x));
        }
    }

    /**
     * NTT 와 역 NTT 가 서로 역함수이고, NTT 영역의 곱이 다항식의 곱(mod X^256 + 1)과 같은지 확인한다.
     */
    @Test
    public void nttIsInvertibleAndMultiplicative() {
        final long q = 8380417L;
        SecureRandom random = new SecureRandom();
        int[] a = new int[256];
        int[] b = new int[256];
        for (int i = 0; i < 256; i++) {
            a[i] = random.nextInt((int) q);
            b[i] = random.nextInt((int) q);
        }
        int[] copy = a.clone();
        MlDsa.ntt(copy);
        MlDsa.invNtt(copy);
        assertArrayEquals(a, copy);

        long[] expected = new long[256];
        for (int i = 0; i < 256; i++) {
            for (int j = 0; j < 256; j++) {
                long product = (long) a[i] * b[j] % q;
                int k = i + j;
                if (k >= 256) {
                    expected[k - 256] = (expected[k - 256] - product + q) % q;
                } else {
                    expected[k] = (expected[k] + product) % q;
                }
            }
        }
        int[] fa = a.clone();
        int[] fb = b.clone();
        MlDsa.ntt(fa);
        MlDsa.ntt(fb);
        for (int i = 0; i < 256; i++) {
            fa[i] = MlDsa.mulMod(fa[i], fb[i]);
        }
        MlDsa.invNtt(fa);
        for (int i = 0; i < 256; i++) {
            assertEquals("계수 " + i, (int) expected[i], fa[i]);
        }
    }

    /**
     * 파라미터 셋의 크기가 FIPS 204 와 같은지 확인한다.
     */
    @Test
    public void parameterSetSizes() {
        int[] pk = {1312, 1952, 2592};
        int[] sk = {2560, 4032, 4896};
        int[] sig = {2420, 3309, 4627};
        MlDsaParameterSet[] sets = MlDsaParameterSet.values();
        for (int i = 0; i < sets.length; i++) {
            assertEquals(pk[i], sets[i].getPublicKeyLength());
            assertEquals(sk[i], sets[i].getPrivateKeyLength());
            assertEquals(sig[i], sets[i].getSignatureLength());
            byte[][] pair = MlDsa.generateKeyPairFromSeed(sets[i], seedOf(i));
            assertEquals(pk[i], pair[0].length);
            assertEquals(sk[i], pair[1].length);
            assertEquals(sig[i], MlDsa.sign(sets[i], pair[1], MESSAGE, null, null).length);
        }
        assertSame(MlDsaParameterSet.ML_DSA_65, MlDsaParameterSet.find("ml_dsa_65"));
        assertSame(MlDsaParameterSet.ML_DSA_87, MlDsaParameterSet.find("OID.2.16.840.1.101.3.4.3.19"));
        assertNull(MlDsaParameterSet.find("ML-DSA-99"));
    }

    /**
     * 서명한 메시지는 검증되고, 메시지, 서명, 공개키, 컨텍스트가 바뀌면 거부하는지 확인한다.
     */
    @Test
    public void signVerifyAndTamper() {
        SecureRandom random = new SecureRandom();
        MlDsaParameterSet set = MlDsaParameterSet.ML_DSA_44;
        byte[][] pair = MlDsa.generateKeyPair(set, random);
        byte[] context = ascii("ctx");
        byte[] sig = MlDsa.sign(set, pair[1], MESSAGE, context, random);
        assertTrue(MlDsa.verify(set, pair[0], MESSAGE, context, sig));
        assertFalse(MlDsa.verify(set, pair[0], MESSAGE, null, sig));
        assertFalse(MlDsa.verify(set, pair[0], MESSAGE, ascii("other"), sig));
        assertFalse(MlDsa.verify(set, pair[0], ascii("different"), context, sig));
        for (int i = 0; i < sig.length; i += 101) {
            byte[] bad = sig.clone();
            bad[i] ^= 0x01;
            assertFalse("서명 바이트 " + i, MlDsa.verify(set, pair[0], MESSAGE, context, bad));
        }
        assertFalse(MlDsa.verify(set, pair[0], MESSAGE, context, java.util.Arrays.copyOf(sig, sig.length - 1)));
        assertFalse(MlDsa.verify(set, pair[0], MESSAGE, context, new byte[0]));
        assertFalse(MlDsa.verify(set, pair[0], MESSAGE, context, null));
        byte[][] other = MlDsa.generateKeyPair(set, random);
        assertFalse(MlDsa.verify(set, other[0], MESSAGE, context, sig));
        try {
            MlDsa.sign(set, pair[1], MESSAGE, new byte[256], random);
            fail("256바이트 컨텍스트는 거부해야 한다.");
        } catch (IllegalArgumentException expected) {
            assertTrue(true);
        }
        try {
            MlDsa.sign(set, new byte[10], MESSAGE, null, random);
            fail("짧은 개인키는 거부해야 한다.");
        } catch (IllegalArgumentException expected) {
            assertTrue(true);
        }
        try {
            MlDsa.verify(set, new byte[10], MESSAGE, null, sig);
            fail("짧은 공개키는 거부해야 한다.");
        } catch (IllegalArgumentException expected) {
            assertTrue(true);
        }
        assertTrue(MlDsa.verify(set, pair[0], MESSAGE, new byte[255], MlDsa.sign(set, pair[1], MESSAGE, new byte[255], random)));
    }

    /**
     * 결정적 서명은 항상 같고 hedged 서명은 매번 다르며, 둘 다 검증되는지 확인한다.
     */
    @Test
    public void deterministicAndHedged() {
        MlDsaParameterSet set = MlDsaParameterSet.ML_DSA_65;
        byte[][] pair = MlDsa.generateKeyPairFromSeed(set, seedOf(9));
        byte[] d1 = MlDsa.signDeterministic(set, pair[1], MESSAGE, null);
        byte[] d2 = MlDsa.signDeterministic(set, pair[1], MESSAGE, null);
        assertArrayEquals(d1, d2);
        byte[] h1 = MlDsa.sign(set, pair[1], MESSAGE, null, null);
        byte[] h2 = MlDsa.sign(set, pair[1], MESSAGE, null, null);
        assertFalse(java.util.Arrays.equals(h1, h2));
        assertFalse(java.util.Arrays.equals(d1, h1));
        assertTrue(MlDsa.verify(set, pair[0], MESSAGE, null, d1));
        assertTrue(MlDsa.verify(set, pair[0], MESSAGE, null, h1));
        assertTrue(MlDsa.verify(set, pair[0], MESSAGE, null, h2));
    }

    /**
     * 개인키에서 공개키를 복원할 수 있고, 일관성이 깨진 개인키는 거부하는지 확인한다.
     */
    @Test
    public void derivePublicKeyFromPrivateKey() {
        MlDsaParameterSet[] sets = MlDsaParameterSet.values();
        for (int i = 0; i < sets.length; i++) {
            byte[][] pair = MlDsa.generateKeyPairFromSeed(sets[i], seedOf(20 + i));
            assertArrayEquals(sets[i].getName(), pair[0], MlDsa.derivePublicKey(sets[i], pair[1]));
            assertTrue(MlDsa.isValidPrivateKey(sets[i], pair[1]));
        }
        MlDsaParameterSet set = MlDsaParameterSet.ML_DSA_44;
        byte[][] pair = MlDsa.generateKeyPairFromSeed(set, seedOf(1));
        byte[] badTr = pair[1].clone();
        badTr[100] ^= 1;
        byte[] badS1 = pair[1].clone();
        badS1[130] ^= 0x07;
        byte[] badT0 = pair[1].clone();
        badT0[badT0.length - 5] ^= 1;
        byte[][] bad = {badTr, badS1, badT0};
        for (int i = 0; i < bad.length; i++) {
            try {
                MlDsa.derivePublicKey(set, bad[i]);
                fail("일관성이 깨진 개인키는 거부해야 한다. #" + i);
            } catch (IllegalArgumentException expected) {
                assertTrue(true);
            }
        }
    }

    /**
     * 사전 해시(HashML-DSA)가 왕복되고, 해시와 컨텍스트가 다르면 거부되며, 순수 방식과 섞이지 않는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void preHashSignatures() throws Exception {
        Provider provider = new JqrlProvider();
        KeyPair pair = KeyPairGenerator.getInstance("ML-DSA-65", provider).generateKeyPair();
        String[] hashes = {"SHA-256", "SHA-512", "SHA3-256", "SHA3-512", "SHAKE128", "SHAKE256"};
        for (int i = 0; i < hashes.length; i++) {
            byte[] sig = sign(provider, pair, SignatureParameterSpec.preHashed(hashes[i]), MESSAGE);
            assertTrue(hashes[i], verify(provider, pair, SignatureParameterSpec.preHashed(hashes[i]), MESSAGE, sig));
            assertFalse(verify(provider, pair, SignatureParameterSpec.preHashed("SHA-384"), MESSAGE, sig));
            assertFalse(verify(provider, pair, SignatureParameterSpec.withContext(null), MESSAGE, sig));
        }
        byte[] pure = sign(provider, pair, SignatureParameterSpec.withContext(null), MESSAGE);
        assertFalse(verify(provider, pair, SignatureParameterSpec.preHashed("SHA-512"), MESSAGE, pure));
        SignatureParameterSpec ctx = new SignatureParameterSpec(ascii("c1"), false, "SHA-512");
        byte[] withCtx = sign(provider, pair, ctx, MESSAGE);
        assertTrue(verify(provider, pair, ctx, MESSAGE, withCtx));
        assertFalse(verify(provider, pair, SignatureParameterSpec.preHashed("SHA-512"), MESSAGE, withCtx));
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
        Signature signer = Signature.getInstance("ML-DSA-65", provider);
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
        Signature verifier = Signature.getInstance("ML-DSA-65", provider);
        verifier.initVerify(pair.getPublic());
        verifier.setParameter(spec);
        verifier.update(message);
        return verifier.verify(signature);
    }

    /**
     * 모든 이름과 OID 로 {@code Signature} 를 꺼낼 수 있고, 서명한 뒤 같은 객체를 다시 쓸 수 있으며, 잘못된 사용을 거부하는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void signatureEngineBehavior() throws Exception {
        Provider provider = new JqrlProvider();
        String[] names = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"};
        String[] oids = {"2.16.840.1.101.3.4.3.17", "2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.3.19"};
        for (int i = 0; i < names.length; i++) {
            KeyPair pair = KeyPairGenerator.getInstance(oids[i], provider).generateKeyPair();
            assertEquals(names[i], pair.getPublic().getAlgorithm());
            Signature signer = Signature.getInstance(names[i], provider);
            signer.initSign(pair.getPrivate());
            signer.update(MESSAGE, 0, 5);
            signer.update(MESSAGE, 5, MESSAGE.length - 5);
            byte[] first = signer.sign();
            signer.update(MESSAGE);
            byte[] second = signer.sign();
            Signature verifier = Signature.getInstance("OID." + oids[i], provider);
            verifier.initVerify(pair.getPublic());
            verifier.update(MESSAGE);
            assertTrue(verifier.verify(first));
            verifier.update(MESSAGE);
            assertTrue(verifier.verify(second));
            verifier.update(MESSAGE);
            assertFalse(verifier.verify(new byte[10]));
        }
        Signature generic = Signature.getInstance("ML-DSA", provider);
        KeyPair p44 = KeyPairGenerator.getInstance("ML-DSA-44", provider).generateKeyPair();
        generic.initSign(p44.getPrivate());
        generic.update(MESSAGE);
        byte[] sig = generic.sign();
        generic.initVerify(p44.getPublic());
        generic.update(MESSAGE);
        assertTrue(generic.verify(sig));

        Signature fixed = Signature.getInstance("ML-DSA-65", provider);
        try {
            fixed.initSign(p44.getPrivate());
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
            Signature fresh = Signature.getInstance("ML-DSA-65", provider);
            fresh.update(MESSAGE);
            fail("초기화 전에는 쓸 수 없다.");
        } catch (SignatureException expected) {
            assertTrue(true);
        }
        try {
            new SignatureParameterSpec(new byte[256], false, null);
            fail("256바이트 컨텍스트는 거부해야 한다.");
        } catch (IllegalArgumentException expected) {
            assertTrue(true);
        }
    }

    /**
     * 키 인코딩이 규격 형식과 같은지, 세 가지 개인키 형식을 읽는지, 소거가 동작하는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void keyEncodings() throws Exception {
        MlDsaParameterSet set = MlDsaParameterSet.ML_DSA_65;
        MlDsaPrivateKey priv = new MlDsaPrivateKey(set, seedOf(5), null);
        MlDsaPublicKey pub = priv.derivePublicKey();
        assertEquals("X.509", pub.getFormat());
        assertEquals("PKCS#8", priv.getFormat());
        assertEquals("308207b2300b0609608648016503040312038207a100", Hex.encode(pub.getEncoded(), 0, 22));
        assertEquals("30820fd8020100300b060960864801650304031204820fc404820fc0", Hex.encode(priv.getEncoded(), 0, 28));
        assertEquals(4060, priv.getEncoded().length);
        byte[] seedForm = priv.encodeSeedForm();
        assertEquals("3034020100300b06096086480165030403120422" + "8020", Hex.encode(seedForm, 0, 22));
        assertEquals(54, seedForm.length);
        assertArrayEquals(seedOf(5), priv.getSeed());

        assertEquals(pub, MlDsaPublicKey.decode(pub.getEncoded()));
        MlDsaPrivateKey fromExpanded = MlDsaPrivateKey.decode(priv.getEncoded());
        assertEquals(priv, fromExpanded);
        assertNull(fromExpanded.getSeed());
        MlDsaPrivateKey fromSeed = MlDsaPrivateKey.decode(seedForm);
        assertEquals(priv, fromSeed);
        assertArrayEquals(seedOf(5), fromSeed.getSeed());
        MlDsaPrivateKey fromBoth = MlDsaPrivateKey.decode(priv.encodeBothForm());
        assertEquals(priv, fromBoth);
        assertArrayEquals(seedOf(5), fromBoth.getSeed());
        assertTrue(priv.toString().indexOf(Hex.encode(seedOf(5))) < 0);

        byte[] sk = priv.getExpandedKey();
        byte[] mismatch = Der.sequence(Der.octetString(seedOf(6)), Der.octetString(sk));
        try {
            MlDsaPrivateKey.decode(new PrivateKeyInfo(new AlgorithmIdentifier(set.getOid(), null), mismatch).encode());
            fail("서로 맞지 않는 시드와 확장 키는 거부해야 한다.");
        } catch (InvalidKeySpecException expected) {
            assertTrue(true);
        }
        try {
            MlDsaPrivateKey.decode(new PrivateKeyInfo(new AlgorithmIdentifier("1.2.840.113549.1.1.1", null),
                    Der.octetString(sk)).encode());
            fail("ML-DSA 가 아닌 키는 거부해야 한다.");
        } catch (InvalidKeySpecException expected) {
            assertTrue(true);
        }
        try {
            MlDsaPublicKey.decode(new byte[] {1, 2, 3});
            fail("잘못된 인코딩은 거부해야 한다.");
        } catch (InvalidKeySpecException expected) {
            assertTrue(true);
        }
        priv.destroy();
        priv.destroy();
        assertTrue(priv.isDestroyed());
        try {
            priv.getExpandedKey();
            fail("소거된 키는 쓸 수 없어야 한다.");
        } catch (IllegalStateException expected) {
            assertTrue(true);
        }
    }

    /**
     * Provider 의 키 쌍 생성기와 키 팩토리가 이름과 OID 로 동작하고, 고정 생성기가 다른 셋을 거부하는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void keyPairGeneratorAndKeyFactory() throws Exception {
        Provider provider = new JqrlProvider();
        KeyPairGenerator any = KeyPairGenerator.getInstance("ML-DSA", provider);
        assertEquals("ML-DSA-65", any.generateKeyPair().getPublic().getAlgorithm());
        any.initialize(new NamedParameterSpec("ML-DSA-87"));
        KeyPair p87 = any.generateKeyPair();
        assertEquals("ML-DSA-87", p87.getPublic().getAlgorithm());
        assertEquals(32, ((MlDsaPrivateKey) p87.getPrivate()).getSeed().length);
        KeyFactory factory = KeyFactory.getInstance("ML-DSA", provider);
        assertEquals(p87.getPublic(), factory.generatePublic(new X509EncodedKeySpec(p87.getPublic().getEncoded())));
        assertEquals(p87.getPrivate(), factory.generatePrivate(new PKCS8EncodedKeySpec(p87.getPrivate().getEncoded())));
        assertArrayEquals(p87.getPublic().getEncoded(),
                factory.getKeySpec(p87.getPublic(), X509EncodedKeySpec.class).getEncoded());
        try {
            KeyFactory.getInstance("ML-DSA-44", provider).generatePublic(new X509EncodedKeySpec(p87.getPublic().getEncoded()));
            fail("고정 팩토리는 다른 셋을 거부해야 한다.");
        } catch (InvalidKeySpecException expected) {
            assertTrue(true);
        }
        try {
            KeyPairGenerator.getInstance("ML-DSA-44", provider).initialize(new NamedParameterSpec("ML-DSA-65"));
            fail("고정 생성기는 다른 셋을 거부해야 한다.");
        } catch (InvalidAlgorithmParameterException expected) {
            assertTrue(true);
        }
        try {
            any.initialize(2048);
            fail("키 크기 방식은 지원하지 않는다.");
        } catch (java.security.InvalidParameterException expected) {
            assertTrue(true);
        }
    }
}
