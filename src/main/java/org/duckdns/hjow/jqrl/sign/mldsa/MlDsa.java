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

import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;

import org.duckdns.hjow.jqrl.digest.Shake;
import org.duckdns.hjow.jqrl.sign.PreHash;
import org.duckdns.hjow.jqrl.util.Bytes;
import org.duckdns.hjow.jqrl.util.ConstantTime;
import org.duckdns.hjow.jqrl.util.Zeroizer;

/**
 * ML-DSA (FIPS 204) 의 핵심 연산이다. 바이트 배열로 키와 서명을 주고받는다.
 * <p>
 * 보통은 {@code Signature.getInstance("ML-DSA-65", "JQRL")} 같은 표준 방식을 쓰고, 이 클래스는 낮은 수준의 규격 함수가 필요할 때 쓴다.
 * </p>
 * <pre>
 * MlDsaParameterSet set = MlDsaParameterSet.ML_DSA_65;
 * byte[][] pair = MlDsa.generateKeyPair(set, random);                       // {공개키 pk, 개인키 sk}
 * byte[] sig = MlDsa.sign(set, pair[1], message, context, random);          // hedged 서명, context 는 0~255바이트
 * boolean ok = MlDsa.verify(set, pair[0], message, context, sig);
 * </pre>
 * <p>
 * 구현 메모 : 비밀 값에 의존하는 분기와 배열 인덱스를 쓰지 않는다. 모듈러 연산은 나눗셈 대신 곱셈과 시프트로 하고,
 * 반올림 함수(Power2Round, Decompose)도 마스크로 계산한다. 서명의 거부 반복은 규격대로 반복 횟수만 드러낸다.
 * 이것은 비밀과 무관한 정보로 알려져 있다. 공개 데이터(행렬 A, 챌린지 샘플링, 힌트 위치)에서만 분기가 있다.
 * 모든 메소드는 상태가 없으므로 여러 스레드가 동시에 불러도 된다.
 * </p>
 */
public final class MlDsa {

    /**
     * 다항식의 계수 개수이다.
     */
    private static final int N = 256;

    /**
     * 모듈러 소수 q 이다.
     */
    private static final int Q = 8380417;

    /**
     * 공개키에서 버리는 하위 비트 수 d 이다.
     */
    private static final int D = 13;

    /**
     * 모듈러 환원용 상수 {@code floor(2^46 / q)} 이다.
     */
    private static final long BARRETT = (1L << 46) / Q;

    /**
     * {@code 256^(-1) mod q} 이다. 역 NTT 의 마지막 곱에 쓴다.
     */
    private static final int INV_256 = (int) power(256, Q - 2);

    /**
     * NTT 에 쓰는 표이다. {@code 1753^BitRev8(i) mod q}
     */
    private static final int[] ZETAS = buildZetas();

    /**
     * 인스턴스를 만들 수 없다. 정적 메소드만 쓴다.
     */
    private MlDsa() {
    }

    // ------------------------------------------------------------------
    // 공개 API
    // ------------------------------------------------------------------

    /**
     * 무작위 시드로 키 쌍을 만든다.
     *
     * @param set 파라미터 셋
     * @param random 난수 발생기. {@code null} 이면 새 {@link SecureRandom} 을 쓴다.
     * @return {@code {공개키 pk, 개인키 sk}}. sk 는 확장 형식이다.
     */
    public static byte[][] generateKeyPair(MlDsaParameterSet set, SecureRandom random) {
        SecureRandom rnd = random == null ? new SecureRandom() : random;
        byte[] seed = new byte[MlDsaParameterSet.SEED_LENGTH];
        rnd.nextBytes(seed);
        try {
            return generateKeyPairFromSeed(set, seed);
        } finally {
            Zeroizer.wipe(seed);
        }
    }

    /**
     * 32바이트 시드({@code ξ})에서 키 쌍을 결정적으로 만든다. (FIPS 204 의 ML-DSA.KeyGen_internal)
     *
     * @param set 파라미터 셋
     * @param seed 32바이트 시드. 비밀이다.
     * @return {@code {공개키 pk, 개인키 sk}}
     * @throws IllegalArgumentException 시드 길이가 32가 아닌 경우
     */
    public static byte[][] generateKeyPairFromSeed(MlDsaParameterSet set, byte[] seed) {
        if (seed == null || seed.length != MlDsaParameterSet.SEED_LENGTH) {
            throw new IllegalArgumentException("시드는 32바이트여야 한다.");
        }
        int k = set.getK();
        int l = set.getL();
        byte[] expanded = Shake.shake256().update(seed).update((byte) k).update((byte) l).squeeze(128);
        byte[] rho = Bytes.slice(expanded, 0, 32);
        byte[] rhoPrime = Bytes.slice(expanded, 32, 64);
        byte[] key = Bytes.slice(expanded, 96, 32);
        Zeroizer.wipe(expanded);

        int[][][] a = expandA(set, rho);
        int[][] s1 = new int[l][];
        int[][] s2 = new int[k][];
        for (int r = 0; r < l; r++) {
            s1[r] = rejBoundedPoly(set, rhoPrime, r);
        }
        for (int r = 0; r < k; r++) {
            s2[r] = rejBoundedPoly(set, rhoPrime, r + l);
        }
        int[][] s1Hat = copyNtt(s1);
        int[][] t1 = new int[k][N];
        int[][] t0 = new int[k][N];
        for (int i = 0; i < k; i++) {
            int[] t = new int[N];
            for (int j = 0; j < l; j++) {
                multiplyAccumulate(a[i][j], s1Hat[j], t);
            }
            invNtt(t);
            addInto(t, s2[i]);
            power2Round(t, t1[i], t0[i]);
            Zeroizer.wipe(t);
        }
        byte[] pk = encodePublicKey(set, rho, t1);
        byte[] tr = Shake.shake256().update(pk).squeeze(64);
        byte[] sk = encodePrivateKey(set, rho, key, tr, s1, s2, t0);
        Zeroizer.wipe(rhoPrime);
        Zeroizer.wipe(key);
        wipeAll(s1);
        wipeAll(s2);
        wipeAll(s1Hat);
        wipeAll(t0);
        return new byte[][] {pk, sk};
    }

    /**
     * 메시지에 서명한다. (FIPS 204 의 ML-DSA.Sign, 순수 방식) 무작위 값을 섞는 hedged 방식이다.
     *
     * @param set 파라미터 셋
     * @param sk 개인키 (확장 형식)
     * @param message 메시지
     * @param context 컨텍스트 문자열 (0~255바이트). {@code null} 이면 빈 값이다.
     * @param random 난수 발생기. {@code null} 이면 새 {@link SecureRandom} 을 쓴다.
     * @return 서명
     * @throws IllegalArgumentException 컨텍스트가 255바이트를 넘거나 개인키가 올바르지 않은 경우
     */
    public static byte[] sign(MlDsaParameterSet set, byte[] sk, byte[] message, byte[] context, SecureRandom random) {
        byte[] rnd = new byte[32];
        (random == null ? new SecureRandom() : random).nextBytes(rnd);
        try {
            return signInternal(set, sk, formatPure(context, message), rnd);
        } finally {
            Zeroizer.wipe(rnd);
        }
    }

    /**
     * 메시지에 결정적으로 서명한다. (무작위 값 대신 32바이트 0 을 쓴다.) 같은 입력에는 항상 같은 서명이 나온다.
     * 부채널 공격(오류 주입 등)에는 hedged 방식이 더 안전하다.
     *
     * @param set 파라미터 셋
     * @param sk 개인키 (확장 형식)
     * @param message 메시지
     * @param context 컨텍스트 문자열 (0~255바이트). {@code null} 이면 빈 값이다.
     * @return 서명
     * @throws IllegalArgumentException 컨텍스트가 255바이트를 넘거나 개인키가 올바르지 않은 경우
     */
    public static byte[] signDeterministic(MlDsaParameterSet set, byte[] sk, byte[] message, byte[] context) {
        return signInternal(set, sk, formatPure(context, message), new byte[32]);
    }

    /**
     * 서명을 검증한다. (FIPS 204 의 ML-DSA.Verify, 순수 방식)
     *
     * @param set 파라미터 셋
     * @param pk 공개키
     * @param message 메시지
     * @param context 컨텍스트 문자열 (0~255바이트). {@code null} 이면 빈 값이다.
     * @param signature 서명
     * @return 올바른 서명이면 {@code true}. 길이나 형식이 잘못된 서명도 예외 없이 {@code false} 이다.
     * @throws IllegalArgumentException 컨텍스트가 255바이트를 넘거나 공개키 길이가 올바르지 않은 경우
     */
    public static boolean verify(MlDsaParameterSet set, byte[] pk, byte[] message, byte[] context, byte[] signature) {
        return verifyInternal(set, pk, formatPure(context, message), signature);
    }

    /**
     * 순수 방식의 서명 대상 {@code M'} 을 만든다. {@code 0x00 || len(ctx) || ctx || M}
     *
     * @param context 컨텍스트 문자열 (0~255바이트). {@code null} 이면 빈 값이다.
     * @param message 메시지
     * @return {@code M'}
     * @throws IllegalArgumentException 컨텍스트가 255바이트를 넘는 경우
     */
    public static byte[] formatPure(byte[] context, byte[] message) {
        return PreHash.formatPure(context, message);
    }

    /**
     * 사전 해시 방식(HashML-DSA)의 서명 대상 {@code M'} 을 만든다. {@code 0x01 || len(ctx) || ctx || OID(해시) || PH(M)}
     *
     * @param context 컨텍스트 문자열 (0~255바이트). {@code null} 이면 빈 값이다.
     * @param hashName 해시 이름 ({@link #preHashNames()} 참고)
     * @param message 메시지. 이 메소드가 해시한다.
     * @return {@code M'}
     * @throws IllegalArgumentException 컨텍스트가 255바이트를 넘는 경우
     * @throws NoSuchAlgorithmException 지원하지 않는 해시이거나 이 JDK 에 해시가 없는 경우
     */
    public static byte[] formatPreHash(byte[] context, String hashName, byte[] message) throws NoSuchAlgorithmException {
        return PreHash.formatPreHash(context, hashName, message);
    }

    /**
     * 사전 해시 방식에서 쓸 수 있는 해시 이름 목록이다. (JDK 에 해당 해시가 있어야 쓸 수 있다.)
     *
     * @return 이름 배열 (자세한 목록은 {@link PreHash#names()})
     */
    public static String[] preHashNames() {
        return PreHash.names();
    }

    /**
     * 서명 대상 {@code M'} 에 서명한다. (FIPS 204 의 ML-DSA.Sign_internal) 시험 벡터 확인용으로 공개한다.
     *
     * @param set 파라미터 셋
     * @param sk 개인키 (확장 형식)
     * @param mPrime 서명 대상 {@code M'}
     * @param rnd 32바이트 값. hedged 방식은 무작위 값, 결정적 방식은 모두 0 이다.
     * @return 서명
     * @throws IllegalArgumentException 개인키가 올바르지 않거나 {@code rnd} 가 32바이트가 아닌 경우
     */
    public static byte[] signInternal(MlDsaParameterSet set, byte[] sk, byte[] mPrime, byte[] rnd) {
        checkPrivateKeyLength(set, sk);
        byte[] tr = Bytes.slice(sk, 64, 64);
        byte[] mu = Shake.shake256().update(tr).update(mPrime).squeeze(64);
        try {
            return signMu(set, sk, mu, rnd);
        } finally {
            Zeroizer.wipe(mu);
        }
    }

    /**
     * 메시지 대표값 {@code μ} 에 서명한다. ({@code μ = SHAKE256(tr || M', 64)}) "외부 μ" 방식의 시험 벡터 확인용으로 공개한다.
     *
     * @param set 파라미터 셋
     * @param sk 개인키 (확장 형식)
     * @param mu 64바이트 {@code μ}
     * @param rnd 32바이트 값
     * @return 서명
     * @throws IllegalArgumentException 개인키가 올바르지 않거나 인자 길이가 맞지 않는 경우
     */
    public static byte[] signMu(MlDsaParameterSet set, byte[] sk, byte[] mu, byte[] rnd) {
        if (mu == null || mu.length != 64 || rnd == null || rnd.length != 32) {
            throw new IllegalArgumentException("mu 는 64바이트, rnd 는 32바이트여야 한다.");
        }
        checkPrivateKeyLength(set, sk);
        int k = set.getK();
        int l = set.getL();
        int gamma1 = set.getGamma1();
        int gamma2 = set.getGamma2();
        int beta = set.getBeta();
        int omega = set.getOmega();

        int offset = 0;
        byte[] rho = Bytes.slice(sk, offset, 32);
        offset += 32;
        byte[] key = Bytes.slice(sk, offset, 32);
        offset += 32 + 64;
        int etaBits = set.getEta() == 2 ? 3 : 4;
        int[][] s1 = new int[l][N];
        int[][] s2 = new int[k][N];
        int[][] t0 = new int[k][N];
        for (int i = 0; i < l; i++) {
            unpackSecret(sk, offset, etaBits, set.getEta(), s1[i]);
            offset += 32 * etaBits;
        }
        for (int i = 0; i < k; i++) {
            unpackSecret(sk, offset, etaBits, set.getEta(), s2[i]);
            offset += 32 * etaBits;
        }
        for (int i = 0; i < k; i++) {
            unpackBits(sk, offset, 13, t0[i]);
            for (int c = 0; c < N; c++) {
                int v = (1 << (D - 1)) - t0[i][c];
                t0[i][c] = v + ((v >> 31) & Q);
            }
            offset += 32 * 13;
        }
        ntt(s1);
        ntt(s2);
        ntt(t0);
        int[][][] a = expandA(set, rho);
        byte[] rhoPrime2 = Shake.shake256().update(key).update(rnd).update(mu).squeeze(64);

        int kappa = 0;
        int[][] y = new int[l][];
        int[][] yHat = new int[l][N];
        int[][] w = new int[k][N];
        int[][] cs2 = new int[k][N];
        int[][] ct0 = new int[k][N];
        int[][] z = new int[l][N];
        byte[] signature = null;
        try {
            for (int attempt = 0; attempt < 5000 && signature == null; attempt++) {
                for (int r = 0; r < l; r++) {
                    y[r] = expandMask(set, rhoPrime2, kappa + r);
                    System.arraycopy(y[r], 0, yHat[r], 0, N);
                    ntt(yHat[r]);
                }
                kappa += l;
                for (int i = 0; i < k; i++) {
                    java.util.Arrays.fill(w[i], 0);
                    for (int j = 0; j < l; j++) {
                        multiplyAccumulate(a[i][j], yHat[j], w[i]);
                    }
                    invNtt(w[i]);
                }
                byte[] w1Encoded = encodeW1(set, w);
                byte[] cTilde = Shake.shake256().update(mu).update(w1Encoded).squeeze(set.getChallengeLength());
                int[] c = sampleInBall(set, cTilde);
                ntt(c);

                boolean reject = false;
                for (int r = 0; r < l; r++) {
                    int[] cs1 = pointwise(c, s1[r]);
                    invNtt(cs1);
                    for (int x = 0; x < N; x++) {
                        z[r][x] = addMod(y[r][x], cs1[x]);
                    }
                    if (exceeds(z[r], gamma1 - beta)) {
                        reject = true;
                    }
                    Zeroizer.wipe(cs1);
                }
                for (int i = 0; i < k; i++) {
                    int[] cs = pointwise(c, s2[i]);
                    invNtt(cs);
                    System.arraycopy(cs, 0, cs2[i], 0, N);
                    Zeroizer.wipe(cs);
                    for (int x = 0; x < N; x++) {
                        int diff = subMod(w[i][x], cs2[i][x]);
                        int low = lowBits(set, diff);
                        int abs = (low ^ (low >> 31)) - (low >> 31);
                        if (abs >= gamma2 - beta) {
                            reject = true;
                        }
                    }
                }
                if (!reject) {
                    int hintCount = 0;
                    byte[][] hints = new byte[k][N];
                    for (int i = 0; i < k; i++) {
                        int[] t = pointwise(c, t0[i]);
                        invNtt(t);
                        System.arraycopy(t, 0, ct0[i], 0, N);
                        Zeroizer.wipe(t);
                        if (exceeds(ct0[i], gamma2)) {
                            reject = true;
                        }
                        for (int x = 0; x < N; x++) {
                            int base = subMod(w[i][x], cs2[i][x]);
                            int shifted = addMod(base, ct0[i][x]);
                            int hint = highBits(set, shifted) != highBits(set, base) ? 1 : 0;
                            hints[i][x] = (byte) hint;
                            hintCount += hint;
                        }
                    }
                    if (!reject && hintCount <= omega) {
                        signature = encodeSignature(set, cTilde, z, hints);
                    }
                }
            }
        } finally {
            Zeroizer.wipe(rhoPrime2);
            Zeroizer.wipe(key);
            wipeAll(s1);
            wipeAll(s2);
            wipeAll(t0);
            wipeAll(y);
            wipeAll(yHat);
            wipeAll(w);
            wipeAll(cs2);
            wipeAll(ct0);
            wipeAll(z);
        }
        if (signature == null) {
            throw new IllegalStateException("서명 생성이 끝나지 않았다. (개인키가 올바르지 않을 수 있다.)");
        }
        return signature;
    }

    /**
     * 서명 대상 {@code M'} 의 서명을 검증한다. (FIPS 204 의 ML-DSA.Verify_internal) 시험 벡터 확인용으로 공개한다.
     *
     * @param set 파라미터 셋
     * @param pk 공개키
     * @param mPrime 서명 대상 {@code M'}
     * @param signature 서명
     * @return 올바른 서명이면 {@code true}
     * @throws IllegalArgumentException 공개키 길이가 올바르지 않은 경우
     */
    public static boolean verifyInternal(MlDsaParameterSet set, byte[] pk, byte[] mPrime, byte[] signature) {
        checkPublicKeyLength(set, pk);
        byte[] tr = Shake.shake256().update(pk).squeeze(64);
        byte[] mu = Shake.shake256().update(tr).update(mPrime).squeeze(64);
        return verifyMu(set, pk, mu, signature);
    }

    /**
     * 메시지 대표값 {@code μ} 의 서명을 검증한다. ({@code μ = SHAKE256(SHAKE256(pk, 64) || M', 64)}) "외부 μ" 방식의 시험 벡터 확인용으로 공개한다.
     *
     * @param set 파라미터 셋
     * @param pk 공개키
     * @param mu 64바이트 {@code μ}
     * @param signature 서명
     * @return 올바른 서명이면 {@code true}. 길이나 형식이 잘못된 서명도 예외 없이 {@code false} 이다.
     * @throws IllegalArgumentException 공개키 길이가 올바르지 않거나 {@code mu} 가 64바이트가 아닌 경우
     */
    public static boolean verifyMu(MlDsaParameterSet set, byte[] pk, byte[] mu, byte[] signature) {
        checkPublicKeyLength(set, pk);
        if (mu == null || mu.length != 64) {
            throw new IllegalArgumentException("mu 는 64바이트여야 한다.");
        }
        if (signature == null || signature.length != set.getSignatureLength()) {
            return false;
        }
        int k = set.getK();
        int l = set.getL();
        int gamma1 = set.getGamma1();
        int cLength = set.getChallengeLength();
        byte[] cTilde = Bytes.slice(signature, 0, cLength);
        int zBits = gamma1 == (1 << 17) ? 18 : 20;
        int[][] z = new int[l][N];
        int offset = cLength;
        for (int i = 0; i < l; i++) {
            unpackBits(signature, offset, zBits, z[i]);
            for (int x = 0; x < N; x++) {
                int v = gamma1 - z[i][x];
                z[i][x] = v + ((v >> 31) & Q);
            }
            offset += 32 * zBits;
        }
        byte[][] hints = decodeHints(set, signature, offset);
        if (hints == null) {
            return false;
        }
        for (int i = 0; i < l; i++) {
            if (exceeds(z[i], gamma1 - set.getBeta())) {
                return false;
            }
        }
        byte[] rho = Bytes.slice(pk, 0, 32);
        int[][] t1 = new int[k][N];
        for (int i = 0; i < k; i++) {
            unpackBits(pk, 32 + 320 * i, 10, t1[i]);
            for (int x = 0; x < N; x++) {
                t1[i][x] = mulMod(t1[i][x], 1 << D);
            }
        }
        int[][][] a = expandA(set, rho);
        int[] c = sampleInBall(set, cTilde);
        ntt(c);
        ntt(z);
        ntt(t1);
        int[][] w = new int[k][N];
        for (int i = 0; i < k; i++) {
            for (int j = 0; j < l; j++) {
                multiplyAccumulate(a[i][j], z[j], w[i]);
            }
            int[] ct1 = pointwise(c, t1[i]);
            for (int x = 0; x < N; x++) {
                w[i][x] = subMod(w[i][x], ct1[x]);
            }
            invNtt(w[i]);
            for (int x = 0; x < N; x++) {
                w[i][x] = useHint(set, hints[i][x], w[i][x]);
            }
        }
        byte[] w1Encoded = encodeW1Values(set, w);
        byte[] expected = Shake.shake256().update(mu).update(w1Encoded).squeeze(cLength);
        return ConstantTime.equals(expected, cTilde);
    }

    /**
     * 확장 개인키에서 공개키를 다시 만든다. 개인키에는 {@code ρ}, {@code s1}, {@code s2} 가 들어 있으므로
     * {@code t = A * s1 + s2} 를 계산해 {@code t1} 을 구할 수 있다. 만든 공개키의 해시가 개인키에 저장된 {@code tr} 과 같은지,
     * 저장된 {@code t0} 이 계산한 값과 같은지도 확인하므로 개인키의 일관성 검사도 된다.
     *
     * @param set 파라미터 셋
     * @param sk 개인키 (확장 형식)
     * @return 공개키
     * @throws IllegalArgumentException 개인키 길이나 계수 범위가 올바르지 않거나, 개인키 안의 값들이 서로 맞지 않는 경우
     */
    public static byte[] derivePublicKey(MlDsaParameterSet set, byte[] sk) {
        checkPrivateKeyLength(set, sk);
        int k = set.getK();
        int l = set.getL();
        int eta = set.getEta();
        int etaBits = eta == 2 ? 3 : 4;
        byte[] rho = Bytes.slice(sk, 0, 32);
        int offset = 128;
        int[][] s1 = new int[l][N];
        int[][] s2 = new int[k][N];
        for (int i = 0; i < l; i++) {
            unpackSecret(sk, offset, etaBits, eta, s1[i]);
            offset += 32 * etaBits;
        }
        for (int i = 0; i < k; i++) {
            unpackSecret(sk, offset, etaBits, eta, s2[i]);
            offset += 32 * etaBits;
        }
        ntt(s1);
        int[][][] a = expandA(set, rho);
        int[][] t1 = new int[k][N];
        int[][] t0 = new int[k][N];
        for (int i = 0; i < k; i++) {
            int[] t = new int[N];
            for (int j = 0; j < l; j++) {
                multiplyAccumulate(a[i][j], s1[j], t);
            }
            invNtt(t);
            addInto(t, s2[i]);
            power2Round(t, t1[i], t0[i]);
            Zeroizer.wipe(t);
        }
        byte[] pk = encodePublicKey(set, rho, t1);
        byte[] tr = Shake.shake256().update(pk).squeeze(64);
        int[] stored = new int[N];
        int bad = ConstantTime.equals(tr, 0, sk, 64, 64) ? 0 : 1;
        int t0Offset = offset;
        for (int i = 0; i < k; i++) {
            unpackBits(sk, t0Offset, 13, stored);
            for (int x = 0; x < N; x++) {
                int v = (1 << (D - 1)) - stored[x];
                bad |= (v + ((v >> 31) & Q)) ^ t0[i][x];
            }
            t0Offset += 32 * 13;
        }
        wipeAll(s1);
        wipeAll(s2);
        wipeAll(t0);
        Zeroizer.wipe(tr);
        if (bad != 0) {
            Zeroizer.wipe(pk);
            throw new IllegalArgumentException("개인키 안의 값들이 서로 맞지 않는다.");
        }
        return pk;
    }

    /**
     * Power2Round 이다. {@code t} 를 {@code t1 * 2^d + t0} 으로 나눈다. ({@code t0} 은 {@code (-2^(d-1), 2^(d-1)]} 범위)
     * 결과 {@code t0} 은 {@code [0, q)} 로 나타낸다.
     *
     * @param t 입력 다항식 ({@code [0, q)})
     * @param t1 상위 비트를 쓸 다항식
     * @param t0 하위 비트를 쓸 다항식
     */
    private static void power2Round(int[] t, int[] t1, int[] t0) {
        for (int c = 0; c < N; c++) {
            int r0 = t[c] & ((1 << D) - 1);
            r0 -= ((1 << (D - 1)) - r0) >> 31 & (1 << D);
            t0[c] = r0 + ((r0 >> 31) & Q);
            t1[c] = (t[c] - r0) >> D;
        }
    }

    // ------------------------------------------------------------------
    // 입력 검사
    // ------------------------------------------------------------------

    /**
     * 개인키 길이를 검사한다.
     *
     * @param set 파라미터 셋
     * @param sk 개인키
     * @throws IllegalArgumentException 길이가 올바르지 않은 경우
     */
    private static void checkPrivateKeyLength(MlDsaParameterSet set, byte[] sk) {
        if (sk == null || sk.length != set.getPrivateKeyLength()) {
            throw new IllegalArgumentException("개인키 길이가 올바르지 않다. " + set.getName() + " 은 " + set.getPrivateKeyLength()
                    + "바이트이다.");
        }
    }

    /**
     * 공개키 길이를 검사한다.
     *
     * @param set 파라미터 셋
     * @param pk 공개키
     * @throws IllegalArgumentException 길이가 올바르지 않은 경우
     */
    private static void checkPublicKeyLength(MlDsaParameterSet set, byte[] pk) {
        if (pk == null || pk.length != set.getPublicKeyLength()) {
            throw new IllegalArgumentException("공개키 길이가 올바르지 않다. " + set.getName() + " 은 " + set.getPublicKeyLength()
                    + "바이트이다.");
        }
    }

    /**
     * 확장 개인키의 내용이 올바른지 확인한다. (길이, 비밀 계수의 범위)
     *
     * @param set 파라미터 셋
     * @param sk 개인키
     * @return 올바르면 {@code true}
     */
    public static boolean isValidPrivateKey(MlDsaParameterSet set, byte[] sk) {
        if (sk == null || sk.length != set.getPrivateKeyLength()) {
            return false;
        }
        int etaBits = set.getEta() == 2 ? 3 : 4;
        int limit = 2 * set.getEta();
        int[] values = new int[N];
        int offset = 128;
        int bad = 0;
        for (int i = 0; i < set.getK() + set.getL(); i++) {
            unpackBits(sk, offset, etaBits, values);
            for (int x = 0; x < N; x++) {
                bad |= (limit - values[x]) >> 31;
            }
            offset += 32 * etaBits;
        }
        return bad == 0;
    }

    // ------------------------------------------------------------------
    // 샘플링
    // ------------------------------------------------------------------

    /**
     * ExpandA 이다. 공개 시드에서 NTT 영역의 행렬 A({@code k x l})를 만든다.
     *
     * @param set 파라미터 셋
     * @param rho 32바이트 공개 시드
     * @return 행렬 A
     */
    private static int[][][] expandA(MlDsaParameterSet set, byte[] rho) {
        int k = set.getK();
        int l = set.getL();
        int[][][] a = new int[k][l][];
        for (int r = 0; r < k; r++) {
            for (int s = 0; s < l; s++) {
                a[r][s] = rejNttPoly(rho, s, r);
            }
        }
        return a;
    }

    /**
     * RejNTTPoly 이다. SHAKE128 스트림에서 거부 샘플링으로 NTT 영역 다항식 하나를 만든다. 입력은 공개 값이다.
     *
     * @param rho 공개 시드
     * @param s 열 번호
     * @param r 행 번호
     * @return NTT 영역 다항식
     */
    private static int[] rejNttPoly(byte[] rho, int s, int r) {
        Shake xof = Shake.shake128().update(rho).update((byte) s).update((byte) r);
        int[] a = new int[N];
        byte[] buf = new byte[168];
        int count = 0;
        while (count < N) {
            xof.squeeze(buf, 0, 168);
            for (int p = 0; p < 168 && count < N; p += 3) {
                int z = (buf[p] & 0xff) | ((buf[p + 1] & 0xff) << 8) | ((buf[p + 2] & 0x7f) << 16);
                if (z < Q) {
                    a[count++] = z;
                }
            }
        }
        return a;
    }

    /**
     * RejBoundedPoly 이다. SHAKE256 스트림에서 {@code [-η, η]} 범위의 계수를 가진 다항식을 만든다. 결과는 {@code [0, q)} 로 나타낸다.
     *
     * @param set 파라미터 셋
     * @param rhoPrime 64바이트 비밀 시드
     * @param index 다항식 번호 (2바이트 리틀 엔디언으로 시드 뒤에 붙인다)
     * @return 다항식
     */
    private static int[] rejBoundedPoly(MlDsaParameterSet set, byte[] rhoPrime, int index) {
        Shake xof = Shake.shake256().update(rhoPrime).update((byte) index).update((byte) (index >> 8));
        int eta = set.getEta();
        int[] a = new int[N];
        byte[] buf = new byte[136];
        int count = 0;
        while (count < N) {
            xof.squeeze(buf, 0, 136);
            for (int p = 0; p < 136 && count < N; p++) {
                int z = buf[p] & 0xff;
                int z0 = z & 15;
                int z1 = z >> 4;
                int c0 = coeffFromHalfByte(eta, z0);
                if (c0 != Integer.MIN_VALUE) {
                    a[count++] = c0 + ((c0 >> 31) & Q);
                }
                int c1 = coeffFromHalfByte(eta, z1);
                if (c1 != Integer.MIN_VALUE && count < N) {
                    a[count++] = c1 + ((c1 >> 31) & Q);
                }
            }
        }
        Zeroizer.wipe(buf);
        return a;
    }

    /**
     * CoeffFromHalfByte 이다. 4비트 값을 거부 샘플링으로 {@code [-η, η]} 계수로 바꾼다.
     *
     * @param eta η (2 또는 4)
     * @param b 0~15 의 값
     * @return 계수. 거부하면 {@link Integer#MIN_VALUE}
     */
    private static int coeffFromHalfByte(int eta, int b) {
        if (eta == 2 && b < 15) {
            return 2 - (b - 5 * ((b * 13) >> 6));
        }
        if (eta == 4 && b < 9) {
            return 4 - b;
        }
        return Integer.MIN_VALUE;
    }

    /**
     * ExpandMask 이다. 마스킹 다항식 하나를 만든다. 계수는 {@code (-γ1, γ1]} 범위이며 {@code [0, q)} 로 나타낸다.
     *
     * @param set 파라미터 셋
     * @param rho 64바이트 비밀 시드
     * @param index 다항식 번호 ({@code κ + r})
     * @return 다항식
     */
    private static int[] expandMask(MlDsaParameterSet set, byte[] rho, int index) {
        int bits = set.getGamma1() == (1 << 17) ? 18 : 20;
        byte[] v = Shake.shake256().update(rho).update((byte) index).update((byte) (index >> 8)).squeeze(32 * bits);
        int[] y = new int[N];
        unpackBits(v, 0, bits, y);
        for (int x = 0; x < N; x++) {
            int c = set.getGamma1() - y[x];
            y[x] = c + ((c >> 31) & Q);
        }
        Zeroizer.wipe(v);
        return y;
    }

    /**
     * SampleInBall 이다. 챌린지 해시에서 계수가 {@code -1, 0, 1} 이고 0 이 아닌 계수가 τ 개인 다항식을 만든다. 입력은 공개 값이다.
     *
     * @param set 파라미터 셋
     * @param cTilde 챌린지 해시 {@code c̃} 전체 ({@code λ / 4} 바이트)
     * @return 다항식 (계수는 {@code [0, q)} 로 나타내며 -1 은 {@code q - 1})
     */
    private static int[] sampleInBall(MlDsaParameterSet set, byte[] cTilde) {
        Shake xof = Shake.shake256().update(cTilde);
        byte[] head = xof.squeeze(8);
        long signs = Bytes.littleEndianToLong(head, 0);
        int tau = set.getTau();
        int[] c = new int[N];
        byte[] buf = new byte[136];
        int pos = buf.length;
        for (int i = N - tau; i < N; i++) {
            int j;
            do {
                if (pos == buf.length) {
                    xof.squeeze(buf, 0, buf.length);
                    pos = 0;
                }
                j = buf[pos++] & 0xff;
            } while (j > i);
            c[i] = c[j];
            c[j] = (int) (((signs >>> (i + tau - N)) & 1L) == 1L ? Q - 1 : 1);
        }
        return c;
    }

    // ------------------------------------------------------------------
    // 반올림 함수
    // ------------------------------------------------------------------

    /**
     * Decompose 의 몫과 나머지를 한꺼번에 계산한다. {@code r + = a mod q} 에 대해 {@code a = r1 * 2γ2 + r0} 이다.
     * 결과는 {@code long} 하나에 담는다. 상위 32비트가 {@code r1}, 하위 32비트가 {@code r0}(부호 있음)이다.
     *
     * @param set 파라미터 셋
     * @param a {@code [0, q)} 의 값
     * @return {@code (r1 << 32) | (r0 & 0xffffffff)}
     */
    private static long decompose(MlDsaParameterSet set, int a) {
        int gamma2 = set.getGamma2();
        int divisor = 2 * gamma2;
        int quotient = (int) (((long) a * set.getDivisorMagic()) >>> 48);
        int rem = a - quotient * divisor;
        int mask = (gamma2 - rem) >> 31;
        rem -= divisor & mask;
        quotient -= mask;
        int top = ConstantTime.eqMask(quotient, (Q - 1) / divisor);
        quotient &= ~top;
        rem += top;
        return (((long) quotient) << 32) | (rem & 0xffffffffL);
    }

    /**
     * HighBits 이다.
     *
     * @param set 파라미터 셋
     * @param a {@code [0, q)} 의 값
     * @return 상위 비트 값
     */
    private static int highBits(MlDsaParameterSet set, int a) {
        return (int) (decompose(set, a) >> 32);
    }

    /**
     * LowBits 이다.
     *
     * @param set 파라미터 셋
     * @param a {@code [0, q)} 의 값
     * @return 하위 비트 값 (부호 있음)
     */
    private static int lowBits(MlDsaParameterSet set, int a) {
        return (int) decompose(set, a);
    }

    /**
     * UseHint 이다. 힌트를 써서 근사값의 상위 비트를 바로잡는다.
     *
     * @param set 파라미터 셋
     * @param hint 힌트 (0 또는 1)
     * @param r {@code [0, q)} 의 값
     * @return 바로잡은 상위 비트
     */
    private static int useHint(MlDsaParameterSet set, int hint, int r) {
        long d = decompose(set, r);
        int r1 = (int) (d >> 32);
        int r0 = (int) d;
        int m = (Q - 1) / (2 * set.getGamma2());
        int positive = (-r0) >> 31;
        int delta = (positive & 2) - 1;
        int adjusted = r1 + hint * delta;
        adjusted += (adjusted >> 31) & m;
        int over = adjusted - m;
        adjusted = over + ((over >> 31) & m);
        return adjusted;
    }

    // ------------------------------------------------------------------
    // 인코딩
    // ------------------------------------------------------------------

    /**
     * 공개키를 인코딩한다. {@code ρ || SimpleBitPack(t1, 10비트)}
     *
     * @param set 파라미터 셋
     * @param rho 공개 시드
     * @param t1 t 의 상위 비트
     * @return 공개키
     */
    private static byte[] encodePublicKey(MlDsaParameterSet set, byte[] rho, int[][] t1) {
        byte[] pk = new byte[set.getPublicKeyLength()];
        System.arraycopy(rho, 0, pk, 0, 32);
        for (int i = 0; i < set.getK(); i++) {
            packBits(t1[i], 10, pk, 32 + 320 * i);
        }
        return pk;
    }

    /**
     * 개인키를 인코딩한다. {@code ρ || K || tr || BitPack(s1) || BitPack(s2) || BitPack(t0)}
     *
     * @param set 파라미터 셋
     * @param rho 공개 시드
     * @param key 서명 키 K
     * @param tr 공개키 해시
     * @param s1 비밀 벡터 s1 ({@code [0, q)} 표현)
     * @param s2 비밀 벡터 s2 ({@code [0, q)} 표현)
     * @param t0 t 의 하위 비트 ({@code [0, q)} 표현)
     * @return 개인키
     */
    private static byte[] encodePrivateKey(MlDsaParameterSet set, byte[] rho, byte[] key, byte[] tr, int[][] s1,
            int[][] s2, int[][] t0) {
        byte[] sk = new byte[set.getPrivateKeyLength()];
        System.arraycopy(rho, 0, sk, 0, 32);
        System.arraycopy(key, 0, sk, 32, 32);
        System.arraycopy(tr, 0, sk, 64, 64);
        int eta = set.getEta();
        int etaBits = eta == 2 ? 3 : 4;
        int offset = 128;
        int[] field = new int[N];
        for (int i = 0; i < s1.length; i++) {
            for (int x = 0; x < N; x++) {
                field[x] = eta - center(s1[i][x]);
            }
            packBits(field, etaBits, sk, offset);
            offset += 32 * etaBits;
        }
        for (int i = 0; i < s2.length; i++) {
            for (int x = 0; x < N; x++) {
                field[x] = eta - center(s2[i][x]);
            }
            packBits(field, etaBits, sk, offset);
            offset += 32 * etaBits;
        }
        for (int i = 0; i < t0.length; i++) {
            for (int x = 0; x < N; x++) {
                field[x] = (1 << (D - 1)) - center(t0[i][x]);
            }
            packBits(field, 13, sk, offset);
            offset += 32 * 13;
        }
        Zeroizer.wipe(field);
        return sk;
    }

    /**
     * 비밀 다항식 하나를 복원한다. {@code η - 필드값} 이 계수이다. 결과는 {@code [0, q)} 표현이다.
     *
     * @param in 입력 배열
     * @param offset 시작 위치
     * @param bits 계수당 비트 수 (3 또는 4)
     * @param eta η
     * @param out 결과 다항식 (길이 256)
     * @throws IllegalArgumentException 범위를 벗어난 계수가 있는 경우
     */
    private static void unpackSecret(byte[] in, int offset, int bits, int eta, int[] out) {
        unpackBits(in, offset, bits, out);
        int bad = 0;
        for (int x = 0; x < N; x++) {
            bad |= (2 * eta - out[x]) >> 31;
            int v = eta - out[x];
            out[x] = v + ((v >> 31) & Q);
        }
        if (bad != 0) {
            throw new IllegalArgumentException("개인키의 비밀 계수가 범위를 벗어났다.");
        }
    }

    /**
     * 서명을 인코딩한다. {@code c̃ || BitPack(z, γ1) || HintBitPack(h)}
     *
     * @param set 파라미터 셋
     * @param cTilde 챌린지 해시
     * @param z 응답 벡터 ({@code [0, q)} 표현)
     * @param hints 힌트 (각 원소가 0 또는 1)
     * @return 서명
     */
    private static byte[] encodeSignature(MlDsaParameterSet set, byte[] cTilde, int[][] z, byte[][] hints) {
        byte[] sig = new byte[set.getSignatureLength()];
        System.arraycopy(cTilde, 0, sig, 0, cTilde.length);
        int gamma1 = set.getGamma1();
        int bits = gamma1 == (1 << 17) ? 18 : 20;
        int offset = cTilde.length;
        int[] field = new int[N];
        for (int i = 0; i < z.length; i++) {
            for (int x = 0; x < N; x++) {
                field[x] = gamma1 - center(z[i][x]);
            }
            packBits(field, bits, sig, offset);
            offset += 32 * bits;
        }
        int index = 0;
        for (int i = 0; i < set.getK(); i++) {
            for (int x = 0; x < N; x++) {
                if (hints[i][x] != 0) {
                    sig[offset + index] = (byte) x;
                    index++;
                }
            }
            sig[offset + set.getOmega() + i] = (byte) index;
        }
        Zeroizer.wipe(field);
        return sig;
    }

    /**
     * HintBitUnpack 이다. 서명 끝의 힌트를 해석한다. 형식이 규격에 맞지 않으면 {@code null} 이다.
     *
     * @param set 파라미터 셋
     * @param sig 서명
     * @param offset 힌트 영역의 시작 위치
     * @return {@code [k][256]} 힌트 배열. 형식 오류이면 {@code null}
     */
    private static byte[][] decodeHints(MlDsaParameterSet set, byte[] sig, int offset) {
        int k = set.getK();
        int omega = set.getOmega();
        byte[][] h = new byte[k][N];
        int index = 0;
        for (int i = 0; i < k; i++) {
            int end = sig[offset + omega + i] & 0xff;
            if (end < index || end > omega) {
                return null;
            }
            int first = index;
            while (index < end) {
                if (index > first && (sig[offset + index - 1] & 0xff) >= (sig[offset + index] & 0xff)) {
                    return null;
                }
                h[i][sig[offset + index] & 0xff] = 1;
                index++;
            }
        }
        for (int i = index; i < omega; i++) {
            if (sig[offset + i] != 0) {
                return null;
            }
        }
        return h;
    }

    /**
     * 벡터 w 의 상위 비트를 인코딩한다. {@code w1Encode(HighBits(w))}
     *
     * @param set 파라미터 셋
     * @param w {@code [0, q)} 표현의 벡터
     * @return 인코딩 결과
     */
    private static byte[] encodeW1(MlDsaParameterSet set, int[][] w) {
        int[][] w1 = new int[w.length][N];
        for (int i = 0; i < w.length; i++) {
            for (int x = 0; x < N; x++) {
                w1[i][x] = highBits(set, w[i][x]);
            }
        }
        return encodeW1Values(set, w1);
    }

    /**
     * 이미 상위 비트인 벡터 w1 을 인코딩한다. {@code SimpleBitPack(w1, (q-1)/(2γ2) - 1)}
     *
     * @param set 파라미터 셋
     * @param w1 상위 비트 벡터
     * @return 인코딩 결과
     */
    private static byte[] encodeW1Values(MlDsaParameterSet set, int[][] w1) {
        int bits = set.getGamma2() == (Q - 1) / 88 ? 6 : 4;
        byte[] out = new byte[32 * bits * w1.length];
        for (int i = 0; i < w1.length; i++) {
            packBits(w1[i], bits, out, 32 * bits * i);
        }
        return out;
    }

    /**
     * 계수를 {@code bits} 비트씩 낮은 비트부터 이어 붙인다.
     *
     * @param f 계수 (각각 {@code bits} 비트 이내의 음수가 아닌 값)
     * @param bits 계수당 비트 수
     * @param out 출력 배열
     * @param off 출력 시작 위치 ({@code 32 * bits} 바이트를 쓴다)
     */
    private static void packBits(int[] f, int bits, byte[] out, int off) {
        long acc = 0;
        int have = 0;
        int pos = off;
        for (int i = 0; i < N; i++) {
            acc |= ((long) f[i]) << have;
            have += bits;
            while (have >= 8) {
                out[pos++] = (byte) acc;
                acc >>>= 8;
                have -= 8;
            }
        }
    }

    /**
     * {@link #packBits} 의 반대이다.
     *
     * @param in 입력 배열
     * @param off 입력 시작 위치 ({@code 32 * bits} 바이트를 읽는다)
     * @param bits 계수당 비트 수
     * @param f 결과 (길이 256)
     */
    private static void unpackBits(byte[] in, int off, int bits, int[] f) {
        long acc = 0;
        int have = 0;
        int pos = off;
        int mask = (1 << bits) - 1;
        for (int i = 0; i < N; i++) {
            while (have < bits) {
                acc |= ((long) (in[pos++] & 0xff)) << have;
                have += 8;
            }
            f[i] = (int) (acc & mask);
            acc >>>= bits;
            have -= bits;
        }
    }

    // ------------------------------------------------------------------
    // 산술
    // ------------------------------------------------------------------

    /**
     * 모듈러 환원이다. {@code x mod q} 를 나눗셈 없이 구한다. (Barrett 방식, 분기 없음)
     *
     * @param x 0 이상 {@code 2^46} 미만의 값
     * @return {@code [0, q)} 의 값
     */
    static int reduce(long x) {
        long t = ((x >>> 23) * BARRETT) >>> 23;
        long r = x - t * Q;
        r -= 2L * Q;
        r += (r >> 63) & (2L * Q);
        r -= Q;
        r += (r >> 63) & Q;
        return (int) r;
    }

    /**
     * 모듈러 곱셈이다.
     *
     * @param a {@code [0, q)} 의 값
     * @param b {@code [0, q)} 의 값
     * @return {@code a * b mod q}
     */
    static int mulMod(int a, int b) {
        return reduce((long) a * b);
    }

    /**
     * 모듈러 덧셈이다.
     *
     * @param a {@code [0, q)} 의 값
     * @param b {@code [0, q)} 의 값
     * @return {@code a + b mod q}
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
     * @return {@code a - b mod q}
     */
    static int subMod(int a, int b) {
        int s = a - b;
        return s + ((s >> 31) & Q);
    }

    /**
     * {@code [0, q)} 표현을 {@code (-q/2, q/2]} 범위의 부호 있는 값으로 바꾼다.
     *
     * @param a {@code [0, q)} 의 값
     * @return 중심화한 값
     */
    private static int center(int a) {
        return a - ((((Q - 1) / 2 - a) >> 31) & Q);
    }

    /**
     * 다항식에 절댓값이 {@code bound} 이상인 계수가 있는지 확인한다.
     *
     * @param f {@code [0, q)} 표현의 다항식
     * @param bound 한계
     * @return 있으면 {@code true}
     */
    private static boolean exceeds(int[] f, int bound) {
        int bad = 0;
        for (int x = 0; x < N; x++) {
            int c = center(f[x]);
            int abs = (c ^ (c >> 31)) - (c >> 31);
            bad |= (abs - bound) >> 31 ^ -1;
        }
        return bad != 0;
    }

    /**
     * 모듈러 거듭제곱이다. (표를 만들 때만 쓴다. 입력은 상수이다.)
     *
     * @param base 밑
     * @param exponent 지수
     * @return {@code base ^ exponent mod q}
     */
    private static long power(long base, long exponent) {
        long result = 1;
        long b = base % Q;
        long e = exponent;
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
     * NTT 표를 계산한다. 클래스를 불러올 때 한 번만 쓴다.
     *
     * @return {@code 1753^BitRev8(i) mod q}, i = 0..255
     */
    private static int[] buildZetas() {
        int[] table = new int[N];
        for (int i = 0; i < N; i++) {
            int rev = 0;
            for (int b = 0; b < 8; b++) {
                rev |= ((i >> b) & 1) << (7 - b);
            }
            table[i] = (int) power(1753, rev);
        }
        return table;
    }

    /**
     * 정방향 NTT 이다. (FIPS 204 의 Algorithm 41) 제자리에서 바뀐다.
     *
     * @param w 다항식
     */
    static void ntt(int[] w) {
        int m = 0;
        for (int len = 128; len >= 1; len >>= 1) {
            for (int start = 0; start < N; start += 2 * len) {
                int z = ZETAS[++m];
                for (int j = start; j < start + len; j++) {
                    int t = mulMod(z, w[j + len]);
                    w[j + len] = subMod(w[j], t);
                    w[j] = addMod(w[j], t);
                }
            }
        }
    }

    /**
     * 벡터의 모든 다항식에 정방향 NTT 를 적용한다.
     *
     * @param v 다항식 벡터
     */
    private static void ntt(int[][] v) {
        for (int i = 0; i < v.length; i++) {
            ntt(v[i]);
        }
    }

    /**
     * 역 NTT 이다. (FIPS 204 의 Algorithm 42) 제자리에서 바뀐다.
     *
     * @param w 다항식
     */
    static void invNtt(int[] w) {
        int m = N;
        for (int len = 1; len < N; len <<= 1) {
            for (int start = 0; start < N; start += 2 * len) {
                int z = Q - ZETAS[--m];
                for (int j = start; j < start + len; j++) {
                    int t = w[j];
                    w[j] = addMod(t, w[j + len]);
                    w[j + len] = mulMod(z, subMod(t, w[j + len]));
                }
            }
        }
        for (int j = 0; j < N; j++) {
            w[j] = mulMod(w[j], INV_256);
        }
    }

    /**
     * NTT 영역의 계수별 곱이다. {@code h += f * g}
     *
     * @param f 첫째 다항식
     * @param g 둘째 다항식
     * @param h 누적할 다항식
     */
    private static void multiplyAccumulate(int[] f, int[] g, int[] h) {
        for (int x = 0; x < N; x++) {
            h[x] = addMod(h[x], mulMod(f[x], g[x]));
        }
    }

    /**
     * NTT 영역의 계수별 곱이다. 새 배열에 결과를 돌려준다.
     *
     * @param f 첫째 다항식
     * @param g 둘째 다항식
     * @return {@code f * g}
     */
    private static int[] pointwise(int[] f, int[] g) {
        int[] h = new int[N];
        for (int x = 0; x < N; x++) {
            h[x] = mulMod(f[x], g[x]);
        }
        return h;
    }

    /**
     * 다항식을 더한다. {@code f += g}
     *
     * @param f 더해질 다항식 (제자리에서 바뀐다)
     * @param g 더할 다항식
     */
    private static void addInto(int[] f, int[] g) {
        for (int x = 0; x < N; x++) {
            f[x] = addMod(f[x], g[x]);
        }
    }

    /**
     * 벡터를 복사해서 NTT 를 적용한다.
     *
     * @param v 다항식 벡터
     * @return NTT 영역의 복사본
     */
    private static int[][] copyNtt(int[][] v) {
        int[][] out = new int[v.length][];
        for (int i = 0; i < v.length; i++) {
            out[i] = v[i].clone();
            ntt(out[i]);
        }
        return out;
    }

    /**
     * 벡터의 모든 다항식을 0 으로 덮어쓴다.
     *
     * @param v 다항식 벡터 (원소가 {@code null} 이어도 된다)
     */
    private static void wipeAll(int[][] v) {
        for (int i = 0; i < v.length; i++) {
            Zeroizer.wipe(v[i]);
        }
    }
}
