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

import org.duckdns.hjow.jqrl.util.Bytes;
import org.duckdns.hjow.jqrl.util.Zeroizer;

/**
 * ChaCha20 스트림 암호이다. (RFC 8439) 256비트 키, 96비트 nonce, 32비트 블록 카운터를 쓴다.
 * <p>
 * 덧셈, XOR, 회전만으로 이루어져 있어 분기나 표 조회가 없으므로 상수 시간이다.
 * 이 클래스는 암호화와 복호화가 같은 연산({@link #xor})인 낮은 수준의 구성요소이다.
 * 인증이 없으므로 직접 쓰지 말고 {@link ChaCha20Poly1305} 를 쓴다.
 * </p>
 */
final class ChaCha20 {

    /**
     * 상태의 앞 4 워드를 이루는 상수이다. ASCII 문자열 {@code "expand 32-byte k"} 이다.
     */
    private static final int[] SIGMA = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};

    /**
     * 한 블록(키 스트림 단위)의 바이트 수이다.
     */
    static final int BLOCK_SIZE = 64;

    /**
     * 인스턴스를 만들 수 없다. 정적 메소드만 쓴다.
     */
    private ChaCha20() {
    }

    /**
     * 키 스트림 블록 하나(64바이트)를 만든다.
     *
     * @param key 32바이트 키
     * @param nonce 12바이트 nonce
     * @param counter 블록 카운터
     * @param out 블록을 쓸 64바이트 배열
     */
    static void block(byte[] key, byte[] nonce, int counter, byte[] out) {
        int[] initial = new int[16];
        for (int i = 0; i < 4; i++) {
            initial[i] = SIGMA[i];
        }
        for (int i = 0; i < 8; i++) {
            initial[4 + i] = Bytes.littleEndianToInt(key, 4 * i);
        }
        initial[12] = counter;
        for (int i = 0; i < 3; i++) {
            initial[13 + i] = Bytes.littleEndianToInt(nonce, 4 * i);
        }
        int[] x = initial.clone();
        for (int round = 0; round < 10; round++) {
            quarterRound(x, 0, 4, 8, 12);
            quarterRound(x, 1, 5, 9, 13);
            quarterRound(x, 2, 6, 10, 14);
            quarterRound(x, 3, 7, 11, 15);
            quarterRound(x, 0, 5, 10, 15);
            quarterRound(x, 1, 6, 11, 12);
            quarterRound(x, 2, 7, 8, 13);
            quarterRound(x, 3, 4, 9, 14);
        }
        for (int i = 0; i < 16; i++) {
            Bytes.intToLittleEndian(x[i] + initial[i], out, 4 * i);
        }
        Zeroizer.wipe(initial);
        Zeroizer.wipe(x);
    }

    /**
     * 입력에 키 스트림을 XOR 한다. 암호화와 복호화에 모두 쓴다.
     *
     * @param key 32바이트 키
     * @param nonce 12바이트 nonce
     * @param counter 첫 블록의 카운터
     * @param in 입력 배열
     * @param inOff 입력 시작 위치
     * @param length 처리할 길이
     * @param out 출력 배열 (입력과 같은 배열의 같은 위치여도 된다)
     * @param outOff 출력 시작 위치
     */
    static void xor(byte[] key, byte[] nonce, int counter, byte[] in, int inOff, int length, byte[] out, int outOff) {
        byte[] stream = new byte[BLOCK_SIZE];
        int done = 0;
        int blockCounter = counter;
        while (done < length) {
            block(key, nonce, blockCounter++, stream);
            int n = Math.min(BLOCK_SIZE, length - done);
            for (int i = 0; i < n; i++) {
                out[outOff + done + i] = (byte) (in[inOff + done + i] ^ stream[i]);
            }
            done += n;
        }
        Zeroizer.wipe(stream);
    }

    /**
     * ChaCha 쿼터 라운드이다.
     *
     * @param x 16 워드 상태
     * @param a 첫째 워드 위치
     * @param b 둘째 워드 위치
     * @param c 셋째 워드 위치
     * @param d 넷째 워드 위치
     */
    private static void quarterRound(int[] x, int a, int b, int c, int d) {
        x[a] += x[b];
        x[d] = Integer.rotateLeft(x[d] ^ x[a], 16);
        x[c] += x[d];
        x[b] = Integer.rotateLeft(x[b] ^ x[c], 12);
        x[a] += x[b];
        x[d] = Integer.rotateLeft(x[d] ^ x[a], 8);
        x[c] += x[d];
        x[b] = Integer.rotateLeft(x[b] ^ x[c], 7);
    }
}
