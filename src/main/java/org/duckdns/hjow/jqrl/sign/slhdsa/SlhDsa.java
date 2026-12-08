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

import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;

import org.duckdns.hjow.jqrl.sign.PreHash;
import org.duckdns.hjow.jqrl.util.Bytes;
import org.duckdns.hjow.jqrl.util.ConstantTime;
import org.duckdns.hjow.jqrl.util.Zeroizer;

/**
 * SLH-DSA (FIPS 205) 의 핵심 연산이다. 바이트 배열로 키와 서명을 주고받는다.
 * <p>
 * 보통은 {@code Signature.getInstance("SLH-DSA-SHA2-128s", "JQRL")} 같은 표준 방식을 쓰고, 이 클래스는 낮은 수준의 규격 함수가 필요할 때 쓴다.
 * </p>
 * <pre>
 * SlhDsaParameterSet set = SlhDsaParameterSet.SLH_DSA_SHAKE_128F;
 * byte[][] pair = SlhDsa.generateKeyPair(set, random);                      // {공개키 pk, 개인키 sk}
 * byte[] sig = SlhDsa.sign(set, pair[1], message, context, random);         // hedged 서명, context 는 0~255바이트
 * boolean ok = SlhDsa.verify(set, pair[0], message, context, sig);
 * </pre>
 * <p>
 * 구조 : WOTS+ 일회용 서명 -&gt; XMSS 트리 -&gt; 하이퍼트리(XMSS 트리를 d 층으로 쌓음), 그리고 메시지 다이제스트를 서명하는 FORS.
 * 개인키는 {@code SK.seed || SK.prf || PK.seed || PK.root} (4n 바이트), 공개키는 {@code PK.seed || PK.root} (2n 바이트)이다.
 * 이 방식은 상태를 보관하지 않으므로 서명할 때마다 개인키를 갱신할 필요가 없다.
 * </p>
 * <p>
 * 구현 메모 : 모든 연산이 해시 호출로 이루어지므로 비밀 값에 의존하는 분기나 표 조회가 없다. 서명 생성은 해시 호출이 매우 많아서
 * 느린 파라미터 셋(s)에서는 순수 자바로 수 초가 걸린다. 모든 메소드는 상태가 없으므로 여러 스레드가 동시에 불러도 된다.
 * </p>
 */
public final class SlhDsa {

    /**
     * 주소 종류 : WOTS+ 해시 체인이다.
     */
    private static final int WOTS_HASH = 0;

    /**
     * 주소 종류 : WOTS+ 공개키 압축이다.
     */
    private static final int WOTS_PK = 1;

    /**
     * 주소 종류 : XMSS 트리의 내부 노드이다.
     */
    private static final int TREE = 2;

    /**
     * 주소 종류 : FORS 트리의 노드이다.
     */
    private static final int FORS_TREE = 3;

    /**
     * 주소 종류 : FORS 루트 압축이다.
     */
    private static final int FORS_ROOTS = 4;

    /**
     * 주소 종류 : WOTS+ 비밀 값 생성이다.
     */
    private static final int WOTS_PRF = 5;

    /**
     * 주소 종류 : FORS 비밀 값 생성이다.
     */
    private static final int FORS_PRF = 6;

    /**
     * WOTS+ 의 윈터니츠 매개변수 w 이다.
     */
    private static final int W = 16;

    /**
     * 인스턴스를 만들 수 없다. 정적 메소드만 쓴다.
     */
    private SlhDsa() {
    }

    // ------------------------------------------------------------------
    // 공개 API
    // ------------------------------------------------------------------

    /**
     * 무작위 시드로 키 쌍을 만든다.
     *
     * @param set 파라미터 셋
     * @param random 난수 발생기. {@code null} 이면 새 {@link SecureRandom} 을 쓴다.
     * @return {@code {공개키 pk, 개인키 sk}}
     */
    public static byte[][] generateKeyPair(SlhDsaParameterSet set, SecureRandom random) {
        SecureRandom rnd = random == null ? new SecureRandom() : random;
        int n = set.getN();
        byte[] skSeed = new byte[n];
        byte[] skPrf = new byte[n];
        byte[] pkSeed = new byte[n];
        rnd.nextBytes(skSeed);
        rnd.nextBytes(skPrf);
        rnd.nextBytes(pkSeed);
        try {
            return generateKeyPairFromSeeds(set, skSeed, skPrf, pkSeed);
        } finally {
            Zeroizer.wipe(skSeed);
            Zeroizer.wipe(skPrf);
            Zeroizer.wipe(pkSeed);
        }
    }

    /**
     * 세 시드로 키 쌍을 결정적으로 만든다. (FIPS 205 의 slh_keygen_internal)
     *
     * @param set 파라미터 셋
     * @param skSeed 비밀 시드 (n 바이트)
     * @param skPrf 비밀 PRF 키 (n 바이트)
     * @param pkSeed 공개 시드 (n 바이트)
     * @return {@code {공개키 pk, 개인키 sk}}
     * @throws IllegalArgumentException 시드 길이가 n 이 아닌 경우
     */
    public static byte[][] generateKeyPairFromSeeds(SlhDsaParameterSet set, byte[] skSeed, byte[] skPrf, byte[] pkSeed) {
        int n = set.getN();
        if (skSeed == null || skPrf == null || pkSeed == null || skSeed.length != n || skPrf.length != n
                || pkSeed.length != n) {
            throw new IllegalArgumentException("세 시드는 모두 " + n + "바이트여야 한다.");
        }
        Context ctx = new Context(set, SlhHash.create(set, pkSeed), skSeed, pkSeed);
        byte[] adrs = new byte[32];
        setLayer(adrs, set.getD() - 1);
        byte[] root = xmssNode(ctx, 0, set.getHPrime(), adrs);
        byte[] pk = Bytes.concat(pkSeed, root);
        byte[] sk = Bytes.concat(skSeed, skPrf, pkSeed, root);
        return new byte[][] {pk, sk};
    }

    /**
     * 메시지에 서명한다. (FIPS 205 의 slh_sign, 순수 방식) 무작위 값을 섞는 hedged 방식이다.
     *
     * @param set 파라미터 셋
     * @param sk 개인키
     * @param message 메시지
     * @param context 컨텍스트 문자열 (0~255바이트). {@code null} 이면 빈 값이다.
     * @param random 난수 발생기. {@code null} 이면 새 {@link SecureRandom} 을 쓴다.
     * @return 서명
     * @throws IllegalArgumentException 컨텍스트가 255바이트를 넘거나 개인키 길이가 올바르지 않은 경우
     */
    public static byte[] sign(SlhDsaParameterSet set, byte[] sk, byte[] message, byte[] context, SecureRandom random) {
        byte[] addrnd = new byte[set.getN()];
        (random == null ? new SecureRandom() : random).nextBytes(addrnd);
        try {
            return signInternal(set, sk, PreHash.formatPure(context, message), addrnd);
        } finally {
            Zeroizer.wipe(addrnd);
        }
    }

    /**
     * 메시지에 결정적으로 서명한다. 같은 입력에는 항상 같은 서명이 나온다. (무작위 값 대신 {@code PK.seed} 를 쓴다.)
     *
     * @param set 파라미터 셋
     * @param sk 개인키
     * @param message 메시지
     * @param context 컨텍스트 문자열 (0~255바이트). {@code null} 이면 빈 값이다.
     * @return 서명
     * @throws IllegalArgumentException 컨텍스트가 255바이트를 넘거나 개인키 길이가 올바르지 않은 경우
     */
    public static byte[] signDeterministic(SlhDsaParameterSet set, byte[] sk, byte[] message, byte[] context) {
        return signInternal(set, sk, PreHash.formatPure(context, message), null);
    }

    /**
     * 서명을 검증한다. (FIPS 205 의 slh_verify, 순수 방식)
     *
     * @param set 파라미터 셋
     * @param pk 공개키
     * @param message 메시지
     * @param context 컨텍스트 문자열 (0~255바이트). {@code null} 이면 빈 값이다.
     * @param signature 서명
     * @return 올바른 서명이면 {@code true}. 길이나 형식이 잘못된 서명도 예외 없이 {@code false} 이다.
     * @throws IllegalArgumentException 컨텍스트가 255바이트를 넘거나 공개키 길이가 올바르지 않은 경우
     */
    public static boolean verify(SlhDsaParameterSet set, byte[] pk, byte[] message, byte[] context, byte[] signature) {
        return verifyInternal(set, pk, PreHash.formatPure(context, message), signature);
    }

    /**
     * 사전 해시 방식(HashSLH-DSA)의 서명 대상 {@code M'} 을 만든다.
     *
     * @param context 컨텍스트 문자열 (0~255바이트). {@code null} 이면 빈 값이다.
     * @param hashName 해시 이름 ({@link PreHash#names()} 참고)
     * @param message 메시지. 이 메소드가 해시한다.
     * @return {@code M'}
     * @throws NoSuchAlgorithmException 지원하지 않는 해시이거나 이 JDK 에 해시가 없는 경우
     */
    public static byte[] formatPreHash(byte[] context, String hashName, byte[] message) throws NoSuchAlgorithmException {
        return PreHash.formatPreHash(context, hashName, message);
    }

    /**
     * 서명 대상 {@code M'} 에 서명한다. (FIPS 205 의 slh_sign_internal) 시험 벡터 확인용으로 공개한다.
     *
     * @param set 파라미터 셋
     * @param sk 개인키
     * @param mPrime 서명 대상 {@code M'}
     * @param addrnd 추가 무작위 값(n 바이트). {@code null} 이면 결정적 방식으로 {@code PK.seed} 를 쓴다.
     * @return 서명
     * @throws IllegalArgumentException 개인키 길이가 올바르지 않거나 {@code addrnd} 길이가 n 이 아닌 경우
     */
    public static byte[] signInternal(SlhDsaParameterSet set, byte[] sk, byte[] mPrime, byte[] addrnd) {
        int n = set.getN();
        if (sk == null || sk.length != set.getPrivateKeyLength()) {
            throw new IllegalArgumentException("개인키 길이가 올바르지 않다. " + set.getName() + " 은 " + set.getPrivateKeyLength()
                    + "바이트이다.");
        }
        if (addrnd != null && addrnd.length != n) {
            throw new IllegalArgumentException("추가 무작위 값은 " + n + "바이트여야 한다.");
        }
        byte[] skSeed = Bytes.slice(sk, 0, n);
        byte[] skPrf = Bytes.slice(sk, n, n);
        byte[] pkSeed = Bytes.slice(sk, 2 * n, n);
        byte[] pkRoot = Bytes.slice(sk, 3 * n, n);
        Context ctx = new Context(set, SlhHash.create(set, pkSeed), skSeed, pkSeed);
        try {
            byte[] optRand = addrnd == null ? pkSeed : addrnd;
            byte[] r = ctx.hash.prfMsg(skPrf, optRand, mPrime);
            byte[] digest = ctx.hash.hMsg(r, pkRoot, mPrime);
            Indices idx = new Indices(set, digest);

            byte[] adrs = new byte[32];
            setTree(adrs, idx.tree);
            setType(adrs, FORS_TREE);
            setKeyPair(adrs, idx.leaf);
            byte[] forsSig = forsSign(ctx, idx.md, adrs);
            byte[] forsPk = forsPkFromSig(ctx, forsSig, idx.md, adrs);
            byte[] htSig = htSign(ctx, forsPk, idx.tree, idx.leaf);
            return Bytes.concat(r, forsSig, htSig);
        } finally {
            Zeroizer.wipe(skSeed);
            Zeroizer.wipe(skPrf);
        }
    }

    /**
     * 서명 대상 {@code M'} 의 서명을 검증한다. (FIPS 205 의 slh_verify_internal) 시험 벡터 확인용으로 공개한다.
     *
     * @param set 파라미터 셋
     * @param pk 공개키
     * @param mPrime 서명 대상 {@code M'}
     * @param signature 서명
     * @return 올바른 서명이면 {@code true}. 길이가 맞지 않는 서명도 {@code false} 이다.
     * @throws IllegalArgumentException 공개키 길이가 올바르지 않은 경우
     */
    public static boolean verifyInternal(SlhDsaParameterSet set, byte[] pk, byte[] mPrime, byte[] signature) {
        int n = set.getN();
        if (pk == null || pk.length != set.getPublicKeyLength()) {
            throw new IllegalArgumentException("공개키 길이가 올바르지 않다. " + set.getName() + " 은 " + set.getPublicKeyLength()
                    + "바이트이다.");
        }
        if (signature == null || signature.length != set.getSignatureLength()) {
            return false;
        }
        byte[] pkSeed = Bytes.slice(pk, 0, n);
        byte[] pkRoot = Bytes.slice(pk, n, n);
        Context ctx = new Context(set, SlhHash.create(set, pkSeed), null, pkSeed);
        byte[] r = Bytes.slice(signature, 0, n);
        int forsLength = set.getK() * (1 + set.getA()) * n;
        byte[] forsSig = Bytes.slice(signature, n, forsLength);
        byte[] htSig = Bytes.slice(signature, n + forsLength, signature.length - n - forsLength);
        byte[] digest = ctx.hash.hMsg(r, pkRoot, mPrime);
        Indices idx = new Indices(set, digest);

        byte[] adrs = new byte[32];
        setTree(adrs, idx.tree);
        setType(adrs, FORS_TREE);
        setKeyPair(adrs, idx.leaf);
        byte[] forsPk = forsPkFromSig(ctx, forsSig, idx.md, adrs);
        return htVerify(ctx, forsPk, htSig, idx.tree, idx.leaf, pkRoot);
    }

    /**
     * 개인키 안의 값들이 서로 맞는지 확인한다. {@code PK.root} 를 시드에서 다시 계산해 저장된 값과 비교한다.
     * 파라미터 셋의 최상위 XMSS 트리 하나를 계산하는 일이라 {@code s} 셋에서는 수 초가 걸릴 수 있다.
     *
     * @param set 파라미터 셋
     * @param sk 개인키
     * @return 일관되면 {@code true}
     */
    public static boolean isConsistentPrivateKey(SlhDsaParameterSet set, byte[] sk) {
        if (sk == null || sk.length != set.getPrivateKeyLength()) {
            return false;
        }
        int n = set.getN();
        byte[][] pair = generateKeyPairFromSeeds(set, Bytes.slice(sk, 0, n), Bytes.slice(sk, n, n), Bytes.slice(sk, 2 * n, n));
        boolean same = ConstantTime.equals(pair[1], sk);
        Zeroizer.wipe(pair[1]);
        return same;
    }

    // ------------------------------------------------------------------
    // 내부 구조
    // ------------------------------------------------------------------

    /**
     * 한 번의 연산에서 공유하는 값 묶음이다.
     */
    private static final class Context {

        /**
         * 파라미터 셋이다.
         */
        final SlhDsaParameterSet set;

        /**
         * 해시 묶음이다.
         */
        final SlhHash hash;

        /**
         * 비밀 시드이다. 검증에서는 {@code null} 이다.
         */
        final byte[] skSeed;

        /**
         * 공개 시드이다.
         */
        final byte[] pkSeed;

        /**
         * 값 묶음을 만든다.
         *
         * @param set 파라미터 셋
         * @param hash 해시 묶음
         * @param skSeed 비밀 시드 ({@code null} 가능)
         * @param pkSeed 공개 시드
         */
        Context(SlhDsaParameterSet set, SlhHash hash, byte[] skSeed, byte[] pkSeed) {
            this.set = set;
            this.hash = hash;
            this.skSeed = skSeed;
            this.pkSeed = pkSeed;
        }
    }

    /**
     * 메시지 해시 출력을 FORS 메시지, 트리 번호, 잎 번호로 나눈 결과이다.
     */
    private static final class Indices {

        /**
         * FORS 가 서명할 메시지 다이제스트이다. ({@code ceil(k * a / 8)} 바이트)
         */
        final byte[] md;

        /**
         * 하이퍼트리 맨 아래 층의 트리 번호이다.
         */
        final long tree;

        /**
         * 그 트리 안의 잎 번호이다.
         */
        final int leaf;

        /**
         * 해시 출력에서 값을 꺼낸다.
         *
         * @param set 파라미터 셋
         * @param digest {@code H_msg} 의 출력 (m 바이트)
         */
        Indices(SlhDsaParameterSet set, byte[] digest) {
            int mdLength = (set.getK() * set.getA() + 7) / 8;
            int treeBits = set.getH() - set.getHPrime();
            int treeLength = (treeBits + 7) / 8;
            int leafLength = (set.getHPrime() + 7) / 8;
            this.md = Bytes.slice(digest, 0, mdLength);
            long t = 0;
            for (int i = 0; i < treeLength; i++) {
                t = (t << 8) | (digest[mdLength + i] & 0xffL);
            }
            this.tree = treeBits >= 64 ? t : t & ((1L << treeBits) - 1);
            long l = 0;
            for (int i = 0; i < leafLength; i++) {
                l = (l << 8) | (digest[mdLength + treeLength + i] & 0xffL);
            }
            this.leaf = (int) (l & ((1L << set.getHPrime()) - 1));
        }
    }

    // ------------------------------------------------------------------
    // 주소
    // ------------------------------------------------------------------

    /**
     * 주소의 계층 번호를 정한다.
     *
     * @param adrs 주소
     * @param layer 계층 번호
     */
    private static void setLayer(byte[] adrs, int layer) {
        Bytes.intToBigEndian(layer, adrs, 0);
    }

    /**
     * 주소의 트리 번호를 정한다. (12바이트 필드이고 위쪽 4바이트는 0)
     *
     * @param adrs 주소
     * @param tree 트리 번호 (부호 없는 64비트로 본다)
     */
    private static void setTree(byte[] adrs, long tree) {
        Bytes.intToBigEndian(0, adrs, 4);
        Bytes.longToBigEndian(tree, adrs, 8);
    }

    /**
     * 주소의 종류를 정하고, 종류별 세 워드를 0 으로 지운다.
     *
     * @param adrs 주소
     * @param type 종류
     */
    private static void setType(byte[] adrs, int type) {
        Bytes.intToBigEndian(type, adrs, 16);
        Bytes.intToBigEndian(0, adrs, 20);
        Bytes.intToBigEndian(0, adrs, 24);
        Bytes.intToBigEndian(0, adrs, 28);
    }

    /**
     * 주소의 키 쌍 번호(첫째 워드)를 정한다.
     *
     * @param adrs 주소
     * @param value 값
     */
    private static void setKeyPair(byte[] adrs, int value) {
        Bytes.intToBigEndian(value, adrs, 20);
    }

    /**
     * 주소의 키 쌍 번호(첫째 워드)를 읽는다.
     *
     * @param adrs 주소
     * @return 키 쌍 번호
     */
    private static int getKeyPair(byte[] adrs) {
        return Bytes.bigEndianToInt(adrs, 20);
    }

    /**
     * 주소의 둘째 워드(체인 번호 또는 트리 높이)를 정한다.
     *
     * @param adrs 주소
     * @param value 값
     */
    private static void setWord2(byte[] adrs, int value) {
        Bytes.intToBigEndian(value, adrs, 24);
    }

    /**
     * 주소의 셋째 워드(해시 번호 또는 트리 인덱스)를 정한다.
     *
     * @param adrs 주소
     * @param value 값
     */
    private static void setWord3(byte[] adrs, int value) {
        Bytes.intToBigEndian(value, adrs, 28);
    }

    /**
     * 주소의 셋째 워드를 읽는다.
     *
     * @param adrs 주소
     * @return 값
     */
    private static int getWord3(byte[] adrs) {
        return Bytes.bigEndianToInt(adrs, 28);
    }

    // ------------------------------------------------------------------
    // WOTS+
    // ------------------------------------------------------------------

    /**
     * 체인 함수이다. 값에 {@code F} 를 {@code steps} 번 반복해서 적용한다.
     *
     * @param ctx 값 묶음
     * @param x 시작 값
     * @param start 시작 위치 i
     * @param steps 반복 횟수 s
     * @param adrs 주소 (해시 번호가 바뀐다)
     * @return 결과 (n 바이트)
     */
    private static byte[] chain(Context ctx, byte[] x, int start, int steps, byte[] adrs) {
        byte[] tmp = x;
        for (int j = start; j < start + steps; j++) {
            setWord3(adrs, j);
            byte[] next = ctx.hash.f(adrs, tmp);
            if (tmp != x) {
                Zeroizer.wipe(tmp);
            }
            tmp = next;
        }
        return tmp;
    }

    /**
     * 메시지(n 바이트)를 WOTS+ 의 {@code len} 개 4비트 숫자로 바꾼다. 끝에 체크섬 3개가 붙는다.
     *
     * @param set 파라미터 셋
     * @param message n 바이트 메시지
     * @return 길이 {@code len} 의 숫자 배열 (각 0~15)
     */
    private static int[] wotsDigits(SlhDsaParameterSet set, byte[] message) {
        int len1 = 2 * set.getN();
        int[] digits = new int[len1 + 3];
        baseB(message, 4, len1, digits, 0);
        int checksum = 0;
        for (int i = 0; i < len1; i++) {
            checksum += W - 1 - digits[i];
        }
        checksum <<= 4;
        byte[] csBytes = {(byte) (checksum >> 8), (byte) checksum};
        baseB(csBytes, 4, 3, digits, len1);
        return digits;
    }

    /**
     * 바이트 배열을 {@code b} 비트씩 끊어 숫자 배열로 바꾼다. (FIPS 205 의 base_2^b)
     *
     * @param x 입력 바이트
     * @param b 숫자 하나의 비트 수
     * @param outLength 만들 숫자의 개수
     * @param out 결과를 쓸 배열
     * @param outOffset 결과 시작 위치
     */
    private static void baseB(byte[] x, int b, int outLength, int[] out, int outOffset) {
        int in = 0;
        int bits = 0;
        long total = 0;
        long mask = (1L << b) - 1;
        for (int i = 0; i < outLength; i++) {
            while (bits < b) {
                total = (total << 8) | (x[in] & 0xffL);
                in++;
                bits += 8;
            }
            bits -= b;
            out[outOffset + i] = (int) ((total >>> bits) & mask);
        }
    }

    /**
     * WOTS+ 공개키를 만든다. (FIPS 205 의 wots_PKgen)
     *
     * @param ctx 값 묶음
     * @param adrs 주소 (종류 WOTS_HASH, 키 쌍 번호가 정해진 것)
     * @return 공개키 (n 바이트)
     */
    private static byte[] wotsPkGen(Context ctx, byte[] adrs) {
        int len = ctx.set.getLen();
        int n = ctx.set.getN();
        byte[] skAdrs = adrs.clone();
        setType(skAdrs, WOTS_PRF);
        setKeyPair(skAdrs, getKeyPair(adrs));
        byte[] tmp = new byte[len * n];
        for (int i = 0; i < len; i++) {
            setWord2(skAdrs, i);
            byte[] sk = ctx.hash.prf(skAdrs, ctx.skSeed);
            setWord2(adrs, i);
            byte[] end = chain(ctx, sk, 0, W - 1, adrs);
            System.arraycopy(end, 0, tmp, i * n, n);
            Zeroizer.wipe(sk);
        }
        byte[] pkAdrs = adrs.clone();
        setType(pkAdrs, WOTS_PK);
        setKeyPair(pkAdrs, getKeyPair(adrs));
        return ctx.hash.t(pkAdrs, tmp);
    }

    /**
     * WOTS+ 로 메시지(n 바이트)에 서명한다. (FIPS 205 의 wots_sign)
     *
     * @param ctx 값 묶음
     * @param message 서명할 n 바이트 (트리의 노드 값)
     * @param adrs 주소 (종류 WOTS_HASH, 키 쌍 번호가 정해진 것)
     * @return 서명 ({@code len * n} 바이트)
     */
    private static byte[] wotsSign(Context ctx, byte[] message, byte[] adrs) {
        int len = ctx.set.getLen();
        int n = ctx.set.getN();
        int[] digits = wotsDigits(ctx.set, message);
        byte[] skAdrs = adrs.clone();
        setType(skAdrs, WOTS_PRF);
        setKeyPair(skAdrs, getKeyPair(adrs));
        byte[] sig = new byte[len * n];
        for (int i = 0; i < len; i++) {
            setWord2(skAdrs, i);
            byte[] sk = ctx.hash.prf(skAdrs, ctx.skSeed);
            setWord2(adrs, i);
            byte[] part = chain(ctx, sk, 0, digits[i], adrs);
            System.arraycopy(part, 0, sig, i * n, n);
            Zeroizer.wipe(sk);
        }
        return sig;
    }

    /**
     * WOTS+ 서명에서 공개키를 계산한다. (FIPS 205 의 wots_pkFromSig)
     *
     * @param ctx 값 묶음
     * @param sig 서명이 들어 있는 배열
     * @param sigOffset WOTS+ 서명의 시작 위치 ({@code len * n} 바이트)
     * @param message 서명된 n 바이트
     * @param adrs 주소 (종류 WOTS_HASH, 키 쌍 번호가 정해진 것)
     * @return 공개키 (n 바이트)
     */
    private static byte[] wotsPkFromSig(Context ctx, byte[] sig, int sigOffset, byte[] message, byte[] adrs) {
        int len = ctx.set.getLen();
        int n = ctx.set.getN();
        int[] digits = wotsDigits(ctx.set, message);
        byte[] tmp = new byte[len * n];
        for (int i = 0; i < len; i++) {
            setWord2(adrs, i);
            byte[] start = Bytes.slice(sig, sigOffset + i * n, n);
            byte[] end = chain(ctx, start, digits[i], W - 1 - digits[i], adrs);
            System.arraycopy(end, 0, tmp, i * n, n);
        }
        byte[] pkAdrs = adrs.clone();
        setType(pkAdrs, WOTS_PK);
        setKeyPair(pkAdrs, getKeyPair(adrs));
        return ctx.hash.t(pkAdrs, tmp);
    }

    // ------------------------------------------------------------------
    // XMSS 와 하이퍼트리
    // ------------------------------------------------------------------

    /**
     * XMSS 트리의 노드를 계산한다. (FIPS 205 의 xmss_node)
     *
     * @param ctx 값 묶음
     * @param index 그 높이에서 몇 번째 노드인지
     * @param height 노드의 높이 (0 이면 잎)
     * @param adrs 주소 (계층과 트리 번호가 정해진 것. 종류 이하는 바뀐다.)
     * @return 노드 값 (n 바이트)
     */
    private static byte[] xmssNode(Context ctx, int index, int height, byte[] adrs) {
        if (height == 0) {
            setType(adrs, WOTS_HASH);
            setKeyPair(adrs, index);
            return wotsPkGen(ctx, adrs);
        }
        byte[] left = xmssNode(ctx, 2 * index, height - 1, adrs);
        byte[] right = xmssNode(ctx, 2 * index + 1, height - 1, adrs);
        setType(adrs, TREE);
        setWord2(adrs, height);
        setWord3(adrs, index);
        return ctx.hash.h(adrs, Bytes.concat(left, right));
    }

    /**
     * XMSS 서명을 만든다. (FIPS 205 의 xmss_sign) WOTS+ 서명 뒤에 인증 경로가 붙는다.
     *
     * @param ctx 값 묶음
     * @param message 서명할 n 바이트
     * @param leafIndex 잎 번호
     * @param adrs 주소 (계층과 트리 번호가 정해진 것)
     * @return {@code (len + h') * n} 바이트
     */
    private static byte[] xmssSign(Context ctx, byte[] message, int leafIndex, byte[] adrs) {
        int hp = ctx.set.getHPrime();
        int n = ctx.set.getN();
        byte[] auth = new byte[hp * n];
        for (int j = 0; j < hp; j++) {
            int sibling = (leafIndex >>> j) ^ 1;
            byte[] node = xmssNode(ctx, sibling, j, adrs);
            System.arraycopy(node, 0, auth, j * n, n);
        }
        setType(adrs, WOTS_HASH);
        setKeyPair(adrs, leafIndex);
        byte[] wots = wotsSign(ctx, message, adrs);
        return Bytes.concat(wots, auth);
    }

    /**
     * XMSS 서명에서 트리의 루트를 계산한다. (FIPS 205 의 xmss_pkFromSig)
     *
     * @param ctx 값 묶음
     * @param leafIndex 잎 번호
     * @param sig 서명 배열
     * @param sigOffset XMSS 서명의 시작 위치 ({@code (len + h') * n} 바이트)
     * @param message 서명된 n 바이트
     * @param adrs 주소 (계층과 트리 번호가 정해진 것)
     * @return 루트 (n 바이트)
     */
    private static byte[] xmssPkFromSig(Context ctx, int leafIndex, byte[] sig, int sigOffset, byte[] message, byte[] adrs) {
        int hp = ctx.set.getHPrime();
        int n = ctx.set.getN();
        int len = ctx.set.getLen();
        setType(adrs, WOTS_HASH);
        setKeyPair(adrs, leafIndex);
        byte[] node = wotsPkFromSig(ctx, sig, sigOffset, message, adrs);
        int authOffset = sigOffset + len * n;
        setType(adrs, TREE);
        setWord3(adrs, leafIndex);
        for (int k = 0; k < hp; k++) {
            setWord2(adrs, k + 1);
            byte[] auth = Bytes.slice(sig, authOffset + k * n, n);
            if (((leafIndex >>> k) & 1) == 0) {
                setWord3(adrs, getWord3(adrs) / 2);
                node = ctx.hash.h(adrs, Bytes.concat(node, auth));
            } else {
                setWord3(adrs, (getWord3(adrs) - 1) / 2);
                node = ctx.hash.h(adrs, Bytes.concat(auth, node));
            }
        }
        return node;
    }

    /**
     * 하이퍼트리로 서명한다. (FIPS 205 의 ht_sign) 맨 아래 층부터 위로 XMSS 서명을 이어 붙인다.
     *
     * @param ctx 값 묶음
     * @param message 서명할 n 바이트 (FORS 공개키)
     * @param treeIndex 맨 아래 층의 트리 번호
     * @param leafIndex 그 트리의 잎 번호
     * @return 하이퍼트리 서명 ({@code d * (len + h') * n} 바이트)
     */
    private static byte[] htSign(Context ctx, byte[] message, long treeIndex, int leafIndex) {
        SlhDsaParameterSet set = ctx.set;
        int d = set.getD();
        int hp = set.getHPrime();
        int xmssLength = (set.getLen() + hp) * set.getN();
        byte[] out = new byte[d * xmssLength];
        byte[] adrs = new byte[32];
        long tree = treeIndex;
        int leaf = leafIndex;
        setTree(adrs, tree);
        byte[] sig = xmssSign(ctx, message, leaf, adrs);
        System.arraycopy(sig, 0, out, 0, xmssLength);
        byte[] root = xmssPkFromSig(ctx, leaf, sig, 0, message, adrs);
        for (int j = 1; j < d; j++) {
            leaf = (int) (tree & ((1L << hp) - 1));
            tree >>>= hp;
            setLayer(adrs, j);
            setTree(adrs, tree);
            sig = xmssSign(ctx, root, leaf, adrs);
            System.arraycopy(sig, 0, out, j * xmssLength, xmssLength);
            if (j < d - 1) {
                root = xmssPkFromSig(ctx, leaf, sig, 0, root, adrs);
            }
        }
        return out;
    }

    /**
     * 하이퍼트리 서명을 검증한다. (FIPS 205 의 ht_verify)
     *
     * @param ctx 값 묶음
     * @param message 서명된 n 바이트 (FORS 공개키)
     * @param htSig 하이퍼트리 서명
     * @param treeIndex 맨 아래 층의 트리 번호
     * @param leafIndex 그 트리의 잎 번호
     * @param pkRoot 공개키의 루트
     * @return 계산한 루트가 공개키의 루트와 같으면 {@code true}
     */
    private static boolean htVerify(Context ctx, byte[] message, byte[] htSig, long treeIndex, int leafIndex,
            byte[] pkRoot) {
        SlhDsaParameterSet set = ctx.set;
        int d = set.getD();
        int hp = set.getHPrime();
        int xmssLength = (set.getLen() + hp) * set.getN();
        byte[] adrs = new byte[32];
        long tree = treeIndex;
        int leaf = leafIndex;
        setTree(adrs, tree);
        byte[] node = xmssPkFromSig(ctx, leaf, htSig, 0, message, adrs);
        for (int j = 1; j < d; j++) {
            leaf = (int) (tree & ((1L << hp) - 1));
            tree >>>= hp;
            setLayer(adrs, j);
            setTree(adrs, tree);
            node = xmssPkFromSig(ctx, leaf, htSig, j * xmssLength, node, adrs);
        }
        return ConstantTime.equals(node, pkRoot);
    }

    // ------------------------------------------------------------------
    // FORS
    // ------------------------------------------------------------------

    /**
     * FORS 의 비밀 값을 만든다. (FIPS 205 의 fors_SKgen)
     *
     * @param ctx 값 묶음
     * @param adrs 주소 (종류 FORS_TREE, 키 쌍 번호가 정해진 것)
     * @param index 전체 FORS 잎 번호
     * @return 비밀 값 (n 바이트)
     */
    private static byte[] forsSkGen(Context ctx, byte[] adrs, int index) {
        byte[] skAdrs = adrs.clone();
        setType(skAdrs, FORS_PRF);
        setKeyPair(skAdrs, getKeyPair(adrs));
        setWord2(skAdrs, 0);
        setWord3(skAdrs, index);
        return ctx.hash.prf(skAdrs, ctx.skSeed);
    }

    /**
     * FORS 트리의 노드를 계산한다. (FIPS 205 의 fors_node)
     *
     * @param ctx 값 묶음
     * @param index 그 높이에서 몇 번째 노드인지
     * @param height 노드의 높이 (0 이면 잎)
     * @param adrs 주소 (종류 FORS_TREE, 키 쌍 번호가 정해진 것)
     * @return 노드 값 (n 바이트)
     */
    private static byte[] forsNode(Context ctx, int index, int height, byte[] adrs) {
        if (height == 0) {
            byte[] sk = forsSkGen(ctx, adrs, index);
            setWord2(adrs, 0);
            setWord3(adrs, index);
            byte[] node = ctx.hash.f(adrs, sk);
            Zeroizer.wipe(sk);
            return node;
        }
        byte[] left = forsNode(ctx, 2 * index, height - 1, adrs);
        byte[] right = forsNode(ctx, 2 * index + 1, height - 1, adrs);
        setWord2(adrs, height);
        setWord3(adrs, index);
        return ctx.hash.h(adrs, Bytes.concat(left, right));
    }

    /**
     * FORS 로 메시지 다이제스트에 서명한다. (FIPS 205 의 fors_sign)
     *
     * @param ctx 값 묶음
     * @param md 메시지 다이제스트 ({@code ceil(k * a / 8)} 바이트)
     * @param adrs 주소 (종류 FORS_TREE, 키 쌍 번호가 정해진 것)
     * @return 서명 ({@code k * (1 + a) * n} 바이트)
     */
    private static byte[] forsSign(Context ctx, byte[] md, byte[] adrs) {
        SlhDsaParameterSet set = ctx.set;
        int a = set.getA();
        int k = set.getK();
        int n = set.getN();
        int[] indices = new int[k];
        baseB(md, a, k, indices, 0);
        byte[] out = new byte[k * (1 + a) * n];
        int pos = 0;
        for (int i = 0; i < k; i++) {
            byte[] sk = forsSkGen(ctx, adrs, (i << a) + indices[i]);
            System.arraycopy(sk, 0, out, pos, n);
            Zeroizer.wipe(sk);
            pos += n;
            for (int j = 0; j < a; j++) {
                int s = (indices[i] >>> j) ^ 1;
                byte[] node = forsNode(ctx, (i << (a - j)) + s, j, adrs);
                System.arraycopy(node, 0, out, pos, n);
                pos += n;
            }
        }
        return out;
    }

    /**
     * FORS 서명에서 공개키를 계산한다. (FIPS 205 의 fors_pkFromSig)
     *
     * @param ctx 값 묶음
     * @param sig FORS 서명 ({@code k * (1 + a) * n} 바이트)
     * @param md 메시지 다이제스트
     * @param adrs 주소 (종류 FORS_TREE, 키 쌍 번호가 정해진 것)
     * @return 공개키 (n 바이트)
     */
    private static byte[] forsPkFromSig(Context ctx, byte[] sig, byte[] md, byte[] adrs) {
        SlhDsaParameterSet set = ctx.set;
        int a = set.getA();
        int k = set.getK();
        int n = set.getN();
        int[] indices = new int[k];
        baseB(md, a, k, indices, 0);
        byte[] roots = new byte[k * n];
        int pos = 0;
        for (int i = 0; i < k; i++) {
            byte[] sk = Bytes.slice(sig, pos, n);
            pos += n;
            setWord2(adrs, 0);
            setWord3(adrs, (i << a) + indices[i]);
            byte[] node = ctx.hash.f(adrs, sk);
            for (int j = 0; j < a; j++) {
                byte[] auth = Bytes.slice(sig, pos, n);
                pos += n;
                setWord2(adrs, j + 1);
                if (((indices[i] >>> j) & 1) == 0) {
                    setWord3(adrs, getWord3(adrs) / 2);
                    node = ctx.hash.h(adrs, Bytes.concat(node, auth));
                } else {
                    setWord3(adrs, (getWord3(adrs) - 1) / 2);
                    node = ctx.hash.h(adrs, Bytes.concat(auth, node));
                }
            }
            System.arraycopy(node, 0, roots, i * n, n);
        }
        byte[] rootsAdrs = adrs.clone();
        setType(rootsAdrs, FORS_ROOTS);
        setKeyPair(rootsAdrs, getKeyPair(adrs));
        return ctx.hash.t(rootsAdrs, roots);
    }
}
