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

import java.security.SecureRandom;

import org.duckdns.hjow.jqrl.digest.KeccakDigest;
import org.duckdns.hjow.jqrl.digest.Shake;
import org.duckdns.hjow.jqrl.util.Bytes;
import org.duckdns.hjow.jqrl.util.ConstantTime;
import org.duckdns.hjow.jqrl.util.Zeroizer;

/**
 * ML-KEM (FIPS 203) 의 핵심 연산이다. 바이트 배열로 키와 암호문을 주고받는다.
 * <p>
 * 보통은 {@link MlKemKeyPairGenerator} 나 {@link JqrlKem} 같은 상위 API 를 쓰고, 이 클래스는 낮은 수준의 규격 함수가 필요할 때 쓴다.
 * </p>
 * <pre>
 * MlKemParameterSet set = MlKemParameterSet.ML_KEM_768;
 * byte[][] pair = MlKem.generateKeyPair(set, random);      // {캡슐화 키 ek, 역캡슐화 키 dk}
 * byte[][] enc  = MlKem.encapsulate(set, pair[0], random); // {공유 비밀 K, 암호문 c}
 * byte[] k      = MlKem.decapsulate(set, pair[1], enc[1]); // 같은 공유 비밀 K
 * </pre>
 * <p>
 * 구현 메모 : 비밀 값에 의존하는 분기와 배열 인덱스를 쓰지 않는다. 모듈러 연산은 나눗셈 대신 곱셈과 시프트(Barrett 방식)로 하고,
 * 압축은 나눗셈 대신 곱셈으로 계산한다. 역캡슐화는 재암호화 결과 비교와 선택을 상수 시간으로 하여 암묵적 거부(implicit rejection)를
 * 규격대로 구현한다. 공개 데이터(행렬 A 를 만드는 거부 샘플링)에서만 분기가 있다.
 * 모든 메소드는 상태가 없으므로 여러 스레드가 동시에 불러도 된다.
 * </p>
 */
public final class MlKem {

    /**
     * 다항식의 계수 개수이다.
     */
    static final int N = 256;

    /**
     * 모듈러 소수 q 이다.
     */
    static final int Q = 3329;

    /**
     * 시드(d, z, m)와 공유 비밀의 길이(바이트)이다.
     */
    private static final int SEED = 32;

    /**
     * Barrett 환원용 상수 {@code floor(2^32 / q)} 이다.
     */
    private static final long BARRETT = 0xFFFFFFFFL / Q;

    /**
     * 압축에서 나눗셈을 대신하는 상수 {@code floor(2^40 / q) + 1} 이다. ({@code n < 2^23} 에서 정확하다.)
     */
    private static final long DIV_Q = (1L << 40) / Q + 1;

    /**
     * NTT 에 쓰는 거듭제곱 표이다. {@code 17^BitRev7(i) mod q}
     */
    private static final int[] ZETAS = buildTable(false);

    /**
     * 기저 곱셈에 쓰는 표이다. {@code 17^(2 * BitRev7(i) + 1) mod q}
     */
    private static final int[] GAMMAS = buildTable(true);

    /**
     * 인스턴스를 만들 수 없다. 정적 메소드만 쓴다.
     */
    private MlKem() {
    }

    // ------------------------------------------------------------------
    // 공개 API
    // ------------------------------------------------------------------

    /**
     * 무작위 시드로 키 쌍을 만든다.
     *
     * @param set 파라미터 셋
     * @param random 난수 발생기. {@code null} 이면 새 {@link SecureRandom} 을 쓴다.
     * @return {@code {캡슐화 키 ek, 역캡슐화 키 dk}}. dk 는 확장 형식이다.
     */
    public static byte[][] generateKeyPair(MlKemParameterSet set, SecureRandom random) {
        SecureRandom rnd = random == null ? new SecureRandom() : random;
        byte[] seed = new byte[MlKemParameterSet.SEED_LENGTH];
        rnd.nextBytes(seed);
        try {
            return generateKeyPairFromSeed(set, seed);
        } finally {
            Zeroizer.wipe(seed);
        }
    }

    /**
     * 64바이트 시드({@code d || z})에서 키 쌍을 결정적으로 만든다. (FIPS 203 의 ML-KEM.KeyGen_internal)
     * 개인키를 시드 형식으로 저장하거나 시험 벡터를 확인할 때 쓴다. 시드는 비밀이다.
     *
     * @param set 파라미터 셋
     * @param seed 64바이트 시드 ({@code d} 32바이트 다음에 {@code z} 32바이트)
     * @return {@code {캡슐화 키 ek, 역캡슐화 키 dk}}
     * @throws IllegalArgumentException 시드 길이가 64가 아닌 경우
     */
    public static byte[][] generateKeyPairFromSeed(MlKemParameterSet set, byte[] seed) {
        if (seed == null || seed.length != MlKemParameterSet.SEED_LENGTH) {
            throw new IllegalArgumentException("시드는 64바이트여야 한다.");
        }
        int k = set.getK();
        byte[] d = Bytes.slice(seed, 0, SEED);
        byte[] z = Bytes.slice(seed, SEED, SEED);
        byte[][] pke = kpkeKeyGen(set, d);
        byte[] ek = pke[0];
        byte[] dkPke = pke[1];
        byte[] dk = Bytes.concat(dkPke, ek, hashH(ek), z);
        Zeroizer.wipe(d);
        Zeroizer.wipe(z);
        Zeroizer.wipe(dkPke);
        if (dk.length != 768 * k + 96) {
            throw new IllegalStateException("내부 오류 : 개인키 길이");
        }
        return new byte[][] {ek, dk};
    }

    /**
     * 캡슐화 키로 공유 비밀을 만들고 암호문으로 감싼다. 입력 검사(FIPS 203 의 7.2절)를 한다.
     *
     * @param set 파라미터 셋
     * @param ek 캡슐화 키
     * @param random 난수 발생기. {@code null} 이면 새 {@link SecureRandom} 을 쓴다.
     * @return {@code {공유 비밀 K(32바이트), 암호문 c}}
     * @throws IllegalArgumentException 캡슐화 키가 올바르지 않은 경우 (길이나 모듈러 검사 실패)
     */
    public static byte[][] encapsulate(MlKemParameterSet set, byte[] ek, SecureRandom random) {
        SecureRandom rnd = random == null ? new SecureRandom() : random;
        byte[] m = new byte[SEED];
        rnd.nextBytes(m);
        try {
            return encapsulateInternal(set, ek, m);
        } finally {
            Zeroizer.wipe(m);
        }
    }

    /**
     * 주어진 난수 {@code m} 으로 결정적으로 캡슐화한다. (FIPS 203 의 ML-KEM.Encaps_internal)
     * 시험 벡터 확인용이다. 운영에서는 {@link #encapsulate(MlKemParameterSet, byte[], SecureRandom)} 를 쓴다.
     * {@code m} 을 재사용하면 안전하지 않다.
     *
     * @param set 파라미터 셋
     * @param ek 캡슐화 키
     * @param m 32바이트 난수
     * @return {@code {공유 비밀 K, 암호문 c}}
     * @throws IllegalArgumentException 캡슐화 키가 올바르지 않거나 {@code m} 이 32바이트가 아닌 경우
     */
    public static byte[][] encapsulateInternal(MlKemParameterSet set, byte[] ek, byte[] m) {
        if (m == null || m.length != SEED) {
            throw new IllegalArgumentException("m 은 32바이트여야 한다.");
        }
        checkEncapsulationKey(set, ek);
        byte[] gInput = Bytes.concat(m, hashH(ek));
        byte[] g = hashG(gInput);
        Zeroizer.wipe(gInput);
        byte[] key = Bytes.slice(g, 0, 32);
        byte[] r = Bytes.slice(g, 32, 32);
        byte[] c = kpkeEncrypt(set, ek, m, r);
        Zeroizer.wipe(g);
        Zeroizer.wipe(r);
        return new byte[][] {key, c};
    }

    /**
     * 암호문에서 공유 비밀을 복원한다. 입력 검사(FIPS 203 의 7.3절)를 하고, 암호문이 변조되었으면 오류 대신
     * 개인키와 암호문에서 유도한 가짜 비밀을 돌려준다. (암묵적 거부)
     *
     * @param set 파라미터 셋
     * @param dk 역캡슐화 키 (확장 형식)
     * @param c 암호문
     * @return 공유 비밀 K (32바이트)
     * @throws IllegalArgumentException 암호문이나 역캡슐화 키의 길이가 올바르지 않거나, 역캡슐화 키의 해시 검사가 실패한 경우
     */
    public static byte[] decapsulate(MlKemParameterSet set, byte[] dk, byte[] c) {
        checkDecapsulationKey(set, dk);
        if (c == null || c.length != set.getCiphertextLength()) {
            throw new IllegalArgumentException("암호문 길이가 올바르지 않다. " + set.getName() + " 은 " + set.getCiphertextLength()
                    + "바이트이다.");
        }
        int k = set.getK();
        byte[] dkPke = Bytes.slice(dk, 0, 384 * k);
        byte[] ekPke = Bytes.slice(dk, 384 * k, 384 * k + 32);
        byte[] h = Bytes.slice(dk, 768 * k + 32, 32);
        byte[] z = Bytes.slice(dk, 768 * k + 64, 32);

        byte[] mPrime = kpkeDecrypt(set, dkPke, c);
        byte[] gInput = Bytes.concat(mPrime, h);
        byte[] g = hashG(gInput);
        Zeroizer.wipe(gInput);
        byte[] kPrime = Bytes.slice(g, 0, 32);
        byte[] rPrime = Bytes.slice(g, 32, 32);
        byte[] kBar = Shake.shake256().update(z).update(c).squeeze(32);
        byte[] cPrime = kpkeEncrypt(set, ekPke, mPrime, rPrime);

        int diff = 0;
        for (int i = 0; i < c.length; i++) {
            diff |= c[i] ^ cPrime[i];
        }
        int same = ConstantTime.eqMask(diff, 0);
        byte[] result = ConstantTime.select(same, kPrime, kBar);

        Zeroizer.wipe(dkPke);
        Zeroizer.wipe(mPrime);
        Zeroizer.wipe(g);
        Zeroizer.wipe(kPrime);
        Zeroizer.wipe(rPrime);
        Zeroizer.wipe(kBar);
        Zeroizer.wipe(z);
        return result;
    }

    /**
     * 캡슐화 키를 검사한다. 길이와, 계수가 모두 {@code q} 미만인지(모듈러 검사)를 본다.
     *
     * @param set 파라미터 셋
     * @param ek 캡슐화 키
     * @throws IllegalArgumentException 올바르지 않은 경우
     */
    public static void checkEncapsulationKey(MlKemParameterSet set, byte[] ek) {
        if (!isValidEncapsulationKey(set, ek)) {
            throw new IllegalArgumentException("올바르지 않은 캡슐화 키이다. " + set.getName() + " 은 "
                    + set.getEncapsulationKeyLength() + "바이트이고 계수가 모두 q 미만이어야 한다.");
        }
    }

    /**
     * 캡슐화 키가 올바른지 확인한다. (길이와 모듈러 검사: {@code ByteEncode12(ByteDecode12(ek)) == ek})
     *
     * @param set 파라미터 셋
     * @param ek 캡슐화 키
     * @return 올바르면 {@code true}
     */
    public static boolean isValidEncapsulationKey(MlKemParameterSet set, byte[] ek) {
        if (ek == null || ek.length != set.getEncapsulationKeyLength()) {
            return false;
        }
        int k = set.getK();
        int[] f = new int[N];
        byte[] re = new byte[384];
        int diff = 0;
        for (int i = 0; i < k; i++) {
            decode(ek, 384 * i, 12, f);
            encode(f, 12, re, 0);
            for (int j = 0; j < 384; j++) {
                diff |= re[j] ^ ek[384 * i + j];
            }
        }
        return diff == 0;
    }

    /**
     * 역캡슐화 키를 검사한다. 길이와, 안에 든 캡슐화 키의 해시가 저장된 해시와 같은지를 본다.
     *
     * @param set 파라미터 셋
     * @param dk 역캡슐화 키
     * @throws IllegalArgumentException 올바르지 않은 경우
     */
    public static void checkDecapsulationKey(MlKemParameterSet set, byte[] dk) {
        if (!isValidDecapsulationKey(set, dk)) {
            throw new IllegalArgumentException("올바르지 않은 역캡슐화 키이다. " + set.getName() + " 은 "
                    + set.getDecapsulationKeyLength() + "바이트이고 내부 해시가 맞아야 한다.");
        }
    }

    /**
     * 역캡슐화 키가 올바른지 확인한다. (길이와 해시 검사)
     *
     * @param set 파라미터 셋
     * @param dk 역캡슐화 키
     * @return 올바르면 {@code true}
     */
    public static boolean isValidDecapsulationKey(MlKemParameterSet set, byte[] dk) {
        if (dk == null || dk.length != set.getDecapsulationKeyLength()) {
            return false;
        }
        int k = set.getK();
        byte[] ek = Bytes.slice(dk, 384 * k, 384 * k + 32);
        byte[] expected = hashH(ek);
        return ConstantTime.equals(expected, 0, dk, 768 * k + 32, 32);
    }

    /**
     * 확장 역캡슐화 키에 들어 있는 캡슐화 키를 꺼낸다.
     *
     * @param set 파라미터 셋
     * @param dk 역캡슐화 키
     * @return 캡슐화 키
     * @throws IllegalArgumentException 길이가 올바르지 않은 경우
     */
    public static byte[] encapsulationKeyOf(MlKemParameterSet set, byte[] dk) {
        if (dk == null || dk.length != set.getDecapsulationKeyLength()) {
            throw new IllegalArgumentException("역캡슐화 키 길이가 올바르지 않다.");
        }
        int k = set.getK();
        return Bytes.slice(dk, 384 * k, 384 * k + 32);
    }

    // ------------------------------------------------------------------
    // K-PKE (FIPS 203 의 5절)
    // ------------------------------------------------------------------

    /**
     * K-PKE.KeyGen 이다.
     *
     * @param set 파라미터 셋
     * @param d 32바이트 시드
     * @return {@code {ekPKE, dkPKE}}
     */
    private static byte[][] kpkeKeyGen(MlKemParameterSet set, byte[] d) {
        int k = set.getK();
        byte[] gInput = Bytes.concat(d, new byte[] {(byte) k});
        byte[] g = hashG(gInput);
        Zeroizer.wipe(gInput);
        byte[] rho = Bytes.slice(g, 0, 32);
        byte[] sigma = Bytes.slice(g, 32, 32);
        int[][][] a = new int[k][k][];
        for (int i = 0; i < k; i++) {
            for (int j = 0; j < k; j++) {
                a[i][j] = sampleNtt(rho, j, i);
            }
        }
        int[][] s = new int[k][];
        int[][] e = new int[k][];
        int n = 0;
        for (int i = 0; i < k; i++) {
            s[i] = cbd(prf(sigma, n++, 64 * set.getEta1()), set.getEta1());
            ntt(s[i]);
        }
        for (int i = 0; i < k; i++) {
            e[i] = cbd(prf(sigma, n++, 64 * set.getEta1()), set.getEta1());
            ntt(e[i]);
        }
        byte[] ek = new byte[384 * k + 32];
        byte[] dkPke = new byte[384 * k];
        for (int i = 0; i < k; i++) {
            int[] t = new int[N];
            for (int j = 0; j < k; j++) {
                multiplyAccumulate(a[i][j], s[j], t);
            }
            addInto(t, e[i]);
            encode(t, 12, ek, 384 * i);
            encode(s[i], 12, dkPke, 384 * i);
            Zeroizer.wipe(t);
        }
        System.arraycopy(rho, 0, ek, 384 * k, 32);
        Zeroizer.wipe(g);
        Zeroizer.wipe(sigma);
        for (int i = 0; i < k; i++) {
            Zeroizer.wipe(s[i]);
            Zeroizer.wipe(e[i]);
        }
        return new byte[][] {ek, dkPke};
    }

    /**
     * K-PKE.Encrypt 이다.
     *
     * @param set 파라미터 셋
     * @param ek 캡슐화 키 (검사를 마친 것)
     * @param m 32바이트 메시지
     * @param r 32바이트 난수
     * @return 암호문
     */
    private static byte[] kpkeEncrypt(MlKemParameterSet set, byte[] ek, byte[] m, byte[] r) {
        int k = set.getK();
        int du = set.getDu();
        int dv = set.getDv();
        byte[] rho = Bytes.slice(ek, 384 * k, 32);
        int[][] t = new int[k][N];
        for (int i = 0; i < k; i++) {
            decode(ek, 384 * i, 12, t[i]);
        }
        int[][][] a = new int[k][k][];
        for (int i = 0; i < k; i++) {
            for (int j = 0; j < k; j++) {
                a[i][j] = sampleNtt(rho, j, i);
            }
        }
        int[][] y = new int[k][];
        int[][] e1 = new int[k][];
        int n = 0;
        for (int i = 0; i < k; i++) {
            y[i] = cbd(prf(r, n++, 64 * set.getEta1()), set.getEta1());
            ntt(y[i]);
        }
        for (int i = 0; i < k; i++) {
            e1[i] = cbd(prf(r, n++, 64 * set.getEta2()), set.getEta2());
        }
        int[] e2 = cbd(prf(r, n, 64 * set.getEta2()), set.getEta2());

        byte[] c = new byte[32 * (du * k + dv)];
        for (int i = 0; i < k; i++) {
            int[] u = new int[N];
            for (int j = 0; j < k; j++) {
                multiplyAccumulate(a[j][i], y[j], u);
            }
            invNtt(u);
            addInto(u, e1[i]);
            compress(u, du);
            encode(u, du, c, 32 * du * i);
        }
        int[] v = new int[N];
        for (int j = 0; j < k; j++) {
            multiplyAccumulate(t[j], y[j], v);
        }
        invNtt(v);
        addInto(v, e2);
        int[] mu = new int[N];
        decode(m, 0, 1, mu);
        decompress(mu, 1);
        addInto(v, mu);
        compress(v, dv);
        encode(v, dv, c, 32 * du * k);
        for (int i = 0; i < k; i++) {
            Zeroizer.wipe(y[i]);
            Zeroizer.wipe(e1[i]);
        }
        Zeroizer.wipe(e2);
        Zeroizer.wipe(mu);
        return c;
    }

    /**
     * K-PKE.Decrypt 이다.
     *
     * @param set 파라미터 셋
     * @param dkPke K-PKE 개인키 (ŝ 의 인코딩)
     * @param c 암호문
     * @return 32바이트 메시지
     */
    private static byte[] kpkeDecrypt(MlKemParameterSet set, byte[] dkPke, byte[] c) {
        int k = set.getK();
        int du = set.getDu();
        int dv = set.getDv();
        int[] w = new int[N];
        for (int i = 0; i < k; i++) {
            int[] u = new int[N];
            decode(c, 32 * du * i, du, u);
            decompress(u, du);
            ntt(u);
            int[] s = new int[N];
            decode(dkPke, 384 * i, 12, s);
            multiplyAccumulate(s, u, w);
            Zeroizer.wipe(s);
        }
        invNtt(w);
        int[] v = new int[N];
        decode(c, 32 * du * k, dv, v);
        decompress(v, dv);
        int[] diff = new int[N];
        for (int i = 0; i < N; i++) {
            diff[i] = subMod(v[i], w[i]);
        }
        compress(diff, 1);
        byte[] m = new byte[32];
        encode(diff, 1, m, 0);
        Zeroizer.wipe(w);
        Zeroizer.wipe(diff);
        return m;
    }

    // ------------------------------------------------------------------
    // 해시와 샘플링
    // ------------------------------------------------------------------

    /**
     * 함수 H = SHA3-256 이다.
     *
     * @param data 입력
     * @return 32바이트 해시
     */
    private static byte[] hashH(byte[] data) {
        return new KeccakDigest.Sha3_256().digest(data);
    }

    /**
     * 함수 G = SHA3-512 이다.
     *
     * @param data 입력
     * @return 64바이트 해시
     */
    private static byte[] hashG(byte[] data) {
        return new KeccakDigest.Sha3_512().digest(data);
    }

    /**
     * 함수 PRF 이다. {@code SHAKE256(s || b)} 에서 {@code length} 바이트를 꺼낸다.
     *
     * @param s 32바이트 시드
     * @param b 1바이트 카운터
     * @param length 출력 길이
     * @return 출력
     */
    private static byte[] prf(byte[] s, int b, int length) {
        return Shake.shake256().update(s).update((byte) b).squeeze(length);
    }

    /**
     * SampleNTT 이다. SHAKE128 스트림에서 거부 샘플링으로 NTT 영역 다항식 하나를 만든다. 입력은 공개 값이다.
     *
     * @param rho 공개 시드
     * @param j 행렬 열 번호
     * @param i 행렬 행 번호
     * @return NTT 영역 다항식
     */
    private static int[] sampleNtt(byte[] rho, int j, int i) {
        Shake xof = Shake.shake128().update(rho).update((byte) j).update((byte) i);
        int[] a = new int[N];
        byte[] buf = new byte[168];
        int count = 0;
        while (count < N) {
            xof.squeeze(buf, 0, 168);
            for (int p = 0; p < 168 && count < N; p += 3) {
                int b0 = buf[p] & 0xff;
                int b1 = buf[p + 1] & 0xff;
                int b2 = buf[p + 2] & 0xff;
                int d1 = b0 + 256 * (b1 & 0x0f);
                int d2 = (b1 >> 4) + 16 * b2;
                if (d1 < Q) {
                    a[count++] = d1;
                }
                if (d2 < Q && count < N) {
                    a[count++] = d2;
                }
            }
        }
        return a;
    }

    /**
     * SamplePolyCBD 이다. 중심 이항 분포에서 작은 계수의 다항식을 만든다.
     *
     * @param bytes {@code 64 * eta} 바이트
     * @param eta η (2 또는 3)
     * @return 계수가 {@code [0, q)} 인 다항식
     */
    private static int[] cbd(byte[] bytes, int eta) {
        int[] f = new int[N];
        for (int i = 0; i < N; i++) {
            int x = 0;
            int y = 0;
            for (int j = 0; j < eta; j++) {
                int bitX = 2 * i * eta + j;
                int bitY = 2 * i * eta + eta + j;
                x += (bytes[bitX >> 3] >> (bitX & 7)) & 1;
                y += (bytes[bitY >> 3] >> (bitY & 7)) & 1;
            }
            int v = x - y;
            f[i] = v + (Q & (v >> 31));
        }
        Zeroizer.wipe(bytes);
        return f;
    }

    // ------------------------------------------------------------------
    // 인코딩과 압축
    // ------------------------------------------------------------------

    /**
     * ByteEncode 이다. 계수를 {@code d} 비트씩 낮은 비트부터 이어 붙인다.
     *
     * @param f 계수 (각각 {@code d} 비트 이내)
     * @param d 계수당 비트 수
     * @param out 출력 배열
     * @param off 출력 시작 위치 ({@code 32 * d} 바이트를 쓴다)
     */
    private static void encode(int[] f, int d, byte[] out, int off) {
        long acc = 0;
        int bits = 0;
        int pos = off;
        for (int i = 0; i < N; i++) {
            acc |= ((long) f[i]) << bits;
            bits += d;
            while (bits >= 8) {
                out[pos++] = (byte) acc;
                acc >>>= 8;
                bits -= 8;
            }
        }
    }

    /**
     * ByteDecode 이다. {@code d} 가 12 이면 계수를 {@code q} 로 나눈 나머지로 줄인다.
     *
     * @param in 입력 배열
     * @param off 입력 시작 위치 ({@code 32 * d} 바이트를 읽는다)
     * @param d 계수당 비트 수
     * @param f 계수를 쓸 길이 256 배열
     */
    private static void decode(byte[] in, int off, int d, int[] f) {
        long acc = 0;
        int bits = 0;
        int pos = off;
        int mask = (1 << d) - 1;
        for (int i = 0; i < N; i++) {
            while (bits < d) {
                acc |= ((long) (in[pos++] & 0xff)) << bits;
                bits += 8;
            }
            int v = (int) (acc & mask);
            acc >>>= d;
            bits -= d;
            if (d == 12) {
                v -= Q;
                v += (v >> 31) & Q;
            }
            f[i] = v;
        }
    }

    /**
     * Compress 이다. {@code round(2^d / q * x) mod 2^d} 를 나눗셈 없이 계산한다.
     *
     * @param f 계수 (제자리에서 바뀐다)
     * @param d 압축 비트 수
     */
    private static void compress(int[] f, int d) {
        int mask = (1 << d) - 1;
        for (int i = 0; i < N; i++) {
            long numerator = (((long) f[i]) << d) + (Q / 2);
            f[i] = (int) ((numerator * DIV_Q) >>> 40) & mask;
        }
    }

    /**
     * Decompress 이다. {@code round(q / 2^d * y)} 를 계산한다.
     *
     * @param f 계수 (제자리에서 바뀐다)
     * @param d 압축 비트 수
     */
    private static void decompress(int[] f, int d) {
        for (int i = 0; i < N; i++) {
            f[i] = (f[i] * Q + (1 << (d - 1))) >> d;
        }
    }

    // ------------------------------------------------------------------
    // 다항식 산술
    // ------------------------------------------------------------------

    /**
     * 0 이상 {@code 2^26} 미만의 정수를 {@code q} 로 나눈 나머지를 구한다. (Barrett 환원, 분기 없음)
     *
     * @param x 0 이상 {@code 2^26} 미만의 정수
     * @return {@code x mod q}
     */
    static int barrett(int x) {
        long t = ((long) x * BARRETT) >>> 32;
        int r = x - (int) t * Q;
        r -= Q;
        r += (r >> 31) & Q;
        return r;
    }

    /**
     * 모듈러 덧셈이다.
     *
     * @param a {@code [0, q)} 의 값
     * @param b {@code [0, q)} 의 값
     * @return {@code (a + b) mod q}
     */
    static int addMod(int a, int b) {
        int s = a + b - Q;
        return s + ((s >> 31) & Q);
    }

    /**
     * 모듈러 뺄셈이다.
     *
     * @param a {@code [0, q)} 의 값
     * @param b {@code [0, q)} 의 값
     * @return {@code (a - b) mod q}
     */
    static int subMod(int a, int b) {
        int s = a - b;
        return s + ((s >> 31) & Q);
    }

    /**
     * 모듈러 곱셈이다.
     *
     * @param a {@code [0, q)} 의 값
     * @param b {@code [0, q)} 의 값
     * @return {@code (a * b) mod q}
     */
    static int mulMod(int a, int b) {
        return barrett(a * b);
    }

    /**
     * 모듈러 거듭제곱이다. (표를 만들 때만 쓴다. 입력은 상수이다.)
     *
     * @param base 밑
     * @param exponent 지수
     * @return {@code base ^ exponent mod q}
     */
    private static long power(long base, int exponent) {
        long result = 1;
        long b = base % Q;
        int e = exponent;
        while (e > 0) {
            if ((e & 1) != 0) {
                result = result * b % Q;
            }
            b = b * b % Q;
            e >>= 1;
        }
        return result;
    }

    /**
     * 거듭제곱 표를 계산한다. 클래스를 불러올 때 한 번만 쓴다. 입력은 모두 상수이다.
     *
     * @param gamma {@code true} 이면 기저 곱셈용 표({@code 17^(2 * BitRev7(i) + 1)}), 아니면 NTT 용 표({@code 17^BitRev7(i)})
     * @return 길이 128 의 표
     */
    private static int[] buildTable(boolean gamma) {
        int[] table = new int[128];
        for (int i = 0; i < 128; i++) {
            int rev = 0;
            for (int b = 0; b < 7; b++) {
                rev |= ((i >> b) & 1) << (6 - b);
            }
            table[i] = (int) power(17, gamma ? 2 * rev + 1 : rev);
        }
        return table;
    }

    /**
     * 정방향 NTT 이다. (FIPS 203 의 Algorithm 9) 제자리에서 바뀐다.
     *
     * @param f 다항식
     */
    static void ntt(int[] f) {
        int i = 1;
        for (int len = 128; len >= 2; len >>= 1) {
            for (int start = 0; start < N; start += 2 * len) {
                int zeta = ZETAS[i++];
                for (int j = start; j < start + len; j++) {
                    int t = mulMod(zeta, f[j + len]);
                    f[j + len] = subMod(f[j], t);
                    f[j] = addMod(f[j], t);
                }
            }
        }
    }

    /**
     * 역 NTT 이다. (FIPS 203 의 Algorithm 10) 제자리에서 바뀐다.
     *
     * @param f 다항식
     */
    static void invNtt(int[] f) {
        int i = 127;
        for (int len = 2; len <= 128; len <<= 1) {
            for (int start = 0; start < N; start += 2 * len) {
                int zeta = ZETAS[i--];
                for (int j = start; j < start + len; j++) {
                    int t = f[j];
                    f[j] = addMod(t, f[j + len]);
                    f[j + len] = mulMod(zeta, subMod(f[j + len], t));
                }
            }
        }
        for (int j = 0; j < N; j++) {
            f[j] = mulMod(f[j], 3303);
        }
    }

    /**
     * NTT 영역에서 두 다항식을 곱해 결과에 더한다. {@code h += f * g} (FIPS 203 의 Algorithm 11)
     *
     * @param f 첫째 다항식
     * @param g 둘째 다항식
     * @param h 누적할 다항식
     */
    static void multiplyAccumulate(int[] f, int[] g, int[] h) {
        for (int i = 0; i < 128; i++) {
            int a0 = f[2 * i];
            int a1 = f[2 * i + 1];
            int b0 = g[2 * i];
            int b1 = g[2 * i + 1];
            int c0 = barrett(a0 * b0 + mulMod(mulMod(a1, b1), GAMMAS[i]));
            int c1 = barrett(a0 * b1 + a1 * b0);
            h[2 * i] = addMod(h[2 * i], c0);
            h[2 * i + 1] = addMod(h[2 * i + 1], c1);
        }
    }

    /**
     * 다항식을 더한다. {@code f += g}
     *
     * @param f 더해질 다항식 (제자리에서 바뀐다)
     * @param g 더할 다항식
     */
    private static void addInto(int[] f, int[] g) {
        for (int i = 0; i < N; i++) {
            f[i] = addMod(f[i], g[i]);
        }
    }
}
