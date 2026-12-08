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
package org.duckdns.hjow.jqrl.digest;

/**
 * Keccak-f[1600] 순열이다. (FIPS 202 의 3절)
 * <p>
 * 상태는 64비트 정수 25개({@code long[25]})이다. 레인 (x, y) 는 인덱스 {@code x + 5 * y} 에 둔다.
 * 순열은 덧셈 없이 XOR, AND, NOT, 회전만 쓰고 표 조회가 없으므로, 입력 값에 따라 실행 시간이나 메모리 접근이 달라지지 않는다.
 * </p>
 * <p>
 * 보통 이 클래스를 직접 쓰지 않고 {@link KeccakSponge}, {@link KeccakDigest}, {@link Shake} 를 쓴다.
 * </p>
 */
public final class KeccakF1600 {

    /**
     * 상태 배열의 길이(64비트 레인 25개)이다.
     */
    public static final int STATE_LANES = 25;

    /**
     * 순열의 라운드 수이다.
     */
    private static final int ROUNDS = 24;

    /**
     * iota 단계에서 라운드마다 레인 0 에 XOR 하는 상수이다.
     */
    private static final long[] ROUND_CONSTANTS = {
        0x0000000000000001L, 0x0000000000008082L, 0x800000000000808aL, 0x8000000080008000L,
        0x000000000000808bL, 0x0000000080000001L, 0x8000000080008081L, 0x8000000000008009L,
        0x000000000000008aL, 0x0000000000000088L, 0x0000000080008009L, 0x000000008000000aL,
        0x000000008000808bL, 0x800000000000008bL, 0x8000000000008089L, 0x8000000000008003L,
        0x8000000000008002L, 0x8000000000000080L, 0x000000000000800aL, 0x800000008000000aL,
        0x8000000080008081L, 0x8000000000008080L, 0x0000000080000001L, 0x8000000080008008L
    };

    /**
     * rho 단계의 회전량이다. pi 단계가 레인을 옮기는 순서({@link #PI_LANES})에 맞춰 나열하였다.
     */
    private static final int[] ROTATIONS = {
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
    };

    /**
     * pi 단계에서 레인이 옮겨 가는 위치이다. 레인 1 에서 시작하여 순서대로 이어진다.
     */
    private static final int[] PI_LANES = {
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
    };

    /**
     * 인스턴스를 만들 수 없다. 정적 메소드만 쓴다.
     */
    private KeccakF1600() {
    }

    /**
     * 상태에 Keccak-f[1600] 순열(24 라운드)을 적용한다. 결과는 같은 배열에 덮어쓴다.
     *
     * @param state 길이 {@link #STATE_LANES}(25) 의 상태 배열. 입력이자 출력이다.
     * @throws IllegalArgumentException 배열이 {@code null} 이거나 길이가 25 가 아닌 경우
     */
    public static void permute(long[] state) {
        if (state == null || state.length != STATE_LANES) {
            throw new IllegalArgumentException("상태 배열의 길이는 " + STATE_LANES + " 이어야 한다.");
        }
        long[] c = new long[5];
        for (int round = 0; round < ROUNDS; round++) {
            // theta : 열의 패리티를 이웃 열에 섞는다.
            for (int x = 0; x < 5; x++) {
                c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
            }
            for (int x = 0; x < 5; x++) {
                long d = c[(x + 4) % 5] ^ Long.rotateLeft(c[(x + 1) % 5], 1);
                for (int y = 0; y < 25; y += 5) {
                    state[y + x] ^= d;
                }
            }
            // rho 와 pi : 레인을 회전시키며 새 위치로 옮긴다.
            long t = state[1];
            for (int i = 0; i < 24; i++) {
                int j = PI_LANES[i];
                long next = state[j];
                state[j] = Long.rotateLeft(t, ROTATIONS[i]);
                t = next;
            }
            // chi : 행마다 비선형 혼합을 한다.
            for (int y = 0; y < 25; y += 5) {
                for (int x = 0; x < 5; x++) {
                    c[x] = state[y + x];
                }
                for (int x = 0; x < 5; x++) {
                    state[y + x] = c[x] ^ (~c[(x + 1) % 5] & c[(x + 2) % 5]);
                }
            }
            // iota : 라운드 상수를 섞는다.
            state[0] ^= ROUND_CONSTANTS[round];
        }
        for (int i = 0; i < 5; i++) {
            c[i] = 0L;
        }
    }
}
