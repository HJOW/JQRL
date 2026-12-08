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

import org.duckdns.hjow.jqrl.util.Zeroizer;

/**
 * AES(FIPS 197) 블록 암호이다. 128비트 블록을 암호화하는 방향만 제공한다. (GCM 은 암호화 방향만 필요하다.)
 * <p>
 * 캐시 타이밍 부채널을 피하기 위해 S-box 표를 쓰지 않는다. 대신 유한체 GF(2^8) 에서 역원(x^254)을 직접 계산하고
 * 아핀 변환을 적용하여 S-box 값을 만든다. 이 계산은 64비트 정수 하나에 8바이트를 담아 한꺼번에 처리하며
 * 분기와 표 조회가 없으므로, 키와 데이터 값에 따라 실행 시간이나 메모리 접근이 달라지지 않는다.
 * 대신 표를 쓰는 구현보다 느리다.
 * </p>
 * <pre>
 * AesEngine aes = new AesEngine(key);        // 키 길이 16, 24, 32 바이트
 * aes.encryptBlock(in, 0, out, 0);           // 16바이트 블록 하나를 암호화
 * aes.destroy();                             // 다 쓰면 라운드 키를 지운다.
 * </pre>
 * <p>
 * 이 클래스만으로는 ECB 처럼 안전하지 않은 사용이 되기 쉽다. 보통은 {@link AesGcm} 을 쓴다.
 * 이 객체는 스레드에 안전하지 않다.
 * </p>
 */
public final class AesEngine {

    /**
     * 블록 크기(바이트)이다.
     */
    public static final int BLOCK_SIZE = 16;

    /**
     * 각 바이트 레인의 최하위 비트만 1 인 64비트 값이다.
     */
    private static final long ONES = 0x0101010101010101L;

    /**
     * 각 바이트 레인의 최상위 비트를 뺀 나머지 비트가 1 인 64비트 값이다.
     */
    private static final long LOW7 = 0x7f7f7f7f7f7f7f7fL;

    /**
     * ShiftRows 에서 새 위치 i 가 가져올 기존 위치이다. (상태는 열 우선 순서이다.)
     */
    private static final int[] SHIFT_ROWS = {0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11};

    /**
     * 키 확장에 쓰는 라운드 상수이다.
     */
    private static final int[] RCON = {0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36};

    /**
     * 라운드 수이다. (AES-128 은 10, AES-192 는 12, AES-256 은 14)
     */
    private final int rounds;

    /**
     * 확장된 라운드 키이다. 길이는 {@code 16 * (rounds + 1)} 바이트이다.
     */
    private final byte[] roundKeys;

    /**
     * 소거 여부이다.
     */
    private boolean destroyed;

    /**
     * AES 엔진을 만든다.
     *
     * @param key 키. 길이는 16, 24, 32 바이트 중 하나여야 한다. 내용은 복사하지 않고 라운드 키 계산에만 쓴다.
     * @throws IllegalArgumentException 키가 {@code null} 이거나 길이가 올바르지 않은 경우
     */
    public AesEngine(byte[] key) {
        if (key == null || (key.length != 16 && key.length != 24 && key.length != 32)) {
            throw new IllegalArgumentException("AES 키는 16, 24, 32 바이트여야 한다.");
        }
        int nk = key.length / 4;
        this.rounds = nk + 6;
        int words = 4 * (rounds + 1);
        this.roundKeys = new byte[words * 4];
        System.arraycopy(key, 0, roundKeys, 0, key.length);
        byte[] temp = new byte[4];
        for (int i = nk; i < words; i++) {
            System.arraycopy(roundKeys, (i - 1) * 4, temp, 0, 4);
            if (i % nk == 0) {
                byte first = temp[0];
                temp[0] = temp[1];
                temp[1] = temp[2];
                temp[2] = temp[3];
                temp[3] = first;
                subWord(temp);
                temp[0] ^= (byte) RCON[i / nk - 1];
            } else if (nk > 6 && i % nk == 4) {
                subWord(temp);
            }
            for (int j = 0; j < 4; j++) {
                roundKeys[i * 4 + j] = (byte) (roundKeys[(i - nk) * 4 + j] ^ temp[j]);
            }
        }
        Zeroizer.wipe(temp);
    }

    /**
     * 16바이트 블록 하나를 암호화한다. 입력과 출력은 같은 배열(같은 위치)이어도 된다.
     *
     * @param in 평문이 있는 배열
     * @param inOff 평문 시작 위치 (16바이트를 읽는다)
     * @param out 암호문을 쓸 배열
     * @param outOff 암호문 시작 위치 (16바이트를 쓴다)
     * @throws IllegalStateException {@link #destroy()} 이후에 부른 경우
     * @throws IllegalArgumentException 범위를 벗어난 경우
     */
    public void encryptBlock(byte[] in, int inOff, byte[] out, int outOff) {
        if (destroyed) {
            throw new IllegalStateException("이미 소거된 AES 엔진이다.");
        }
        if (inOff < 0 || inOff + BLOCK_SIZE > in.length || outOff < 0 || outOff + BLOCK_SIZE > out.length) {
            throw new IllegalArgumentException("블록 범위가 배열을 벗어났다.");
        }
        byte[] s = new byte[BLOCK_SIZE];
        for (int i = 0; i < BLOCK_SIZE; i++) {
            s[i] = (byte) (in[inOff + i] ^ roundKeys[i]);
        }
        byte[] t = new byte[BLOCK_SIZE];
        for (int round = 1; round < rounds; round++) {
            subBytes(s);
            for (int i = 0; i < BLOCK_SIZE; i++) {
                t[i] = s[SHIFT_ROWS[i]];
            }
            mixColumnsAndAddKey(t, s, round * BLOCK_SIZE);
        }
        subBytes(s);
        for (int i = 0; i < BLOCK_SIZE; i++) {
            t[i] = (byte) (s[SHIFT_ROWS[i]] ^ roundKeys[rounds * BLOCK_SIZE + i]);
        }
        System.arraycopy(t, 0, out, outOff, BLOCK_SIZE);
        Zeroizer.wipe(s);
        Zeroizer.wipe(t);
    }

    /**
     * 라운드 키를 0 으로 덮어쓴다. 이후에는 이 엔진을 쓸 수 없다. 여러 번 불러도 안전하다.
     */
    public void destroy() {
        Zeroizer.wipe(roundKeys);
        destroyed = true;
    }

    /**
     * 키 크기를 알려 준다.
     *
     * @return 키 길이(바이트)
     */
    public int getKeyLength() {
        return (rounds - 6) * 4;
    }

    /**
     * 열 단위로 MixColumns 를 적용하고 라운드 키를 더한다.
     *
     * @param src ShiftRows 를 마친 상태 (열 우선 순서)
     * @param dst 결과를 쓸 상태
     * @param keyOffset 라운드 키의 시작 위치
     */
    private void mixColumnsAndAddKey(byte[] src, byte[] dst, int keyOffset) {
        for (int c = 0; c < 4; c++) {
            int a0 = src[4 * c] & 0xff;
            int a1 = src[4 * c + 1] & 0xff;
            int a2 = src[4 * c + 2] & 0xff;
            int a3 = src[4 * c + 3] & 0xff;
            int all = a0 ^ a1 ^ a2 ^ a3;
            dst[4 * c] = (byte) (a0 ^ all ^ xtime(a0 ^ a1) ^ roundKeys[keyOffset + 4 * c]);
            dst[4 * c + 1] = (byte) (a1 ^ all ^ xtime(a1 ^ a2) ^ roundKeys[keyOffset + 4 * c + 1]);
            dst[4 * c + 2] = (byte) (a2 ^ all ^ xtime(a2 ^ a3) ^ roundKeys[keyOffset + 4 * c + 2]);
            dst[4 * c + 3] = (byte) (a3 ^ all ^ xtime(a3 ^ a0) ^ roundKeys[keyOffset + 4 * c + 3]);
        }
    }

    /**
     * 바이트 값에 {@code x} 를 곱한다. (GF(2^8), 분기 없음)
     *
     * @param b 0~255 범위의 값
     * @return 0~255 범위의 결과
     */
    private static int xtime(int b) {
        return ((b << 1) ^ (((b >>> 7) & 1) * 0x1b)) & 0xff;
    }

    /**
     * 상태 16바이트 전체에 SubBytes 를 적용한다.
     *
     * @param s 상태. 제자리에서 바뀐다.
     */
    private static void subBytes(byte[] s) {
        long lo = 0;
        long hi = 0;
        for (int i = 7; i >= 0; i--) {
            lo = (lo << 8) | (s[i] & 0xffL);
            hi = (hi << 8) | (s[8 + i] & 0xffL);
        }
        lo = sbox(lo);
        hi = sbox(hi);
        for (int i = 0; i < 8; i++) {
            s[i] = (byte) (lo >>> (8 * i));
            s[8 + i] = (byte) (hi >>> (8 * i));
        }
    }

    /**
     * 4바이트 워드에 SubWord 를 적용한다.
     *
     * @param w 4바이트 워드. 제자리에서 바뀐다.
     */
    private static void subWord(byte[] w) {
        long x = (w[0] & 0xffL) | ((w[1] & 0xffL) << 8) | ((w[2] & 0xffL) << 16) | ((w[3] & 0xffL) << 24);
        x = sbox(x);
        for (int i = 0; i < 4; i++) {
            w[i] = (byte) (x >>> (8 * i));
        }
    }

    /**
     * 64비트 값에 담긴 8개 바이트 각각에 AES S-box 를 적용한다. 분기와 표 조회가 없다.
     *
     * @param x 입력 8바이트
     * @return S-box 를 적용한 8바이트
     */
    static long sbox(long x) {
        long a2 = gfMul(gfMul(x, x), x);
        long a3 = gfMul(gfMul(a2, a2), x);
        long p = gfMul(a3, a3);
        p = gfMul(p, p);
        p = gfMul(p, p);
        long a6 = gfMul(p, a3);
        long a7 = gfMul(gfMul(a6, a6), x);
        long inv = gfMul(a7, a7);
        long r = inv ^ rotl8(inv, 1) ^ rotl8(inv, 2) ^ rotl8(inv, 3) ^ rotl8(inv, 4);
        return r ^ (0x63L * ONES);
    }

    /**
     * 8개 바이트 레인에서 각각 GF(2^8) 곱셈을 한다. (기약 다항식 x^8 + x^4 + x^3 + x + 1)
     *
     * @param a 곱해지는 8바이트
     * @param b 곱하는 8바이트
     * @return 레인별 곱
     */
    private static long gfMul(long a, long b) {
        long r = 0;
        long m = a;
        for (int i = 0; i < 8; i++) {
            long bit = ((b >>> i) & ONES) * 0xff;
            r ^= m & bit;
            m = ((m & LOW7) << 1) ^ (((m >>> 7) & ONES) * 0x1b);
        }
        return r;
    }

    /**
     * 8개 바이트 레인 각각을 왼쪽으로 회전한다.
     *
     * @param x 입력 8바이트
     * @param k 회전량 (1~7)
     * @return 회전한 8바이트
     */
    private static long rotl8(long x, int k) {
        long hiMask = ((0xffL << k) & 0xffL) * ONES;
        long loMask = (0xffL >>> (8 - k)) * ONES;
        return ((x << k) & hiMask) | ((x >>> (8 - k)) & loMask);
    }
}
