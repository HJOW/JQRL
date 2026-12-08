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

import org.duckdns.hjow.jqrl.util.Bytes;
import org.duckdns.hjow.jqrl.util.Zeroizer;

/**
 * Keccak 스펀지 구조이다. (FIPS 202 의 4절) 데이터를 흡수(absorb)한 뒤, 원하는 만큼 짜낸다(squeeze).
 * <p>
 * 사용 순서 : {@link #absorb(byte[], int, int)} 를 여러 번 불러 입력을 넣고, {@link #squeeze(byte[], int, int)} 로 출력을 꺼낸다.
 * 처음 짜내는 순간 패딩이 적용되며 입력이 확정된다. 그 뒤에는 입력을 더 넣을 수 없고, 짜내기는 이어서 계속할 수 있다.
 * {@link #reset()} 은 처음 상태로 되돌린다.
 * </p>
 * <p>
 * 율(rate)은 8의 배수 바이트여야 하며, 용량(capacity)은 {@code 200 - rate} 바이트이다.
 * 도메인 구분 접미사 {@code suffix} 는 SHA-3 이 {@code 0x06}, SHAKE 가 {@code 0x1F} 이다.
 * 이 객체는 스레드에 안전하지 않다.
 * </p>
 */
public final class KeccakSponge {

    /**
     * 상태 전체의 바이트 수(1600비트)이다.
     */
    private static final int STATE_BYTES = 200;

    /**
     * 한 번에 흡수하거나 짜내는 바이트 수(율)이다.
     */
    private final int rate;

    /**
     * 패딩 앞에 붙는 도메인 구분 비트 묶음이다. SHA-3 은 {@code 0x06}, SHAKE 는 {@code 0x1F} 이다.
     */
    private final int suffix;

    /**
     * Keccak 상태(64비트 레인 25개)이다.
     */
    private long[] state = new long[KeccakF1600.STATE_LANES];

    /**
     * 흡수 중인, 아직 율을 채우지 못한 입력 조각이다. 짜내는 단계에서는 상태에서 꺼낸 출력 블록을 담는다.
     */
    private byte[] buffer;

    /**
     * {@link #buffer} 에서 지금 쓰고 있는 위치이다. 흡수 중에는 채워진 길이, 짜내는 중에는 이미 꺼낸 길이이다.
     */
    private int position;

    /**
     * 짜내는 단계에 들어갔는지 여부이다.
     */
    private boolean squeezing;

    /**
     * 스펀지를 만든다.
     *
     * @param rateBytes 율(바이트). 8의 배수이고 8 이상 200 미만이어야 한다. (SHA3-256 은 136, SHAKE128 은 168)
     * @param suffix 도메인 구분 접미사 (SHA-3 은 {@code 0x06}, SHAKE 는 {@code 0x1F})
     * @throws IllegalArgumentException 율이 올바르지 않거나, 접미사가 1~127 범위가 아닌 경우
     */
    public KeccakSponge(int rateBytes, int suffix) {
        if (rateBytes < 8 || rateBytes >= STATE_BYTES || (rateBytes & 7) != 0) {
            throw new IllegalArgumentException("율은 8의 배수이고 8 이상 200 미만이어야 한다 : " + rateBytes);
        }
        if (suffix < 1 || suffix > 0x7F) {
            throw new IllegalArgumentException("접미사는 1 이상 127 이하여야 한다 : " + suffix);
        }
        this.rate = rateBytes;
        this.suffix = suffix;
        this.buffer = new byte[rateBytes];
    }

    /**
     * 복사 생성자이다. 상태와 진행 위치까지 그대로 복제한다.
     *
     * @param other 복제할 스펀지
     */
    private KeccakSponge(KeccakSponge other) {
        this.rate = other.rate;
        this.suffix = other.suffix;
        this.state = other.state.clone();
        this.buffer = other.buffer.clone();
        this.position = other.position;
        this.squeezing = other.squeezing;
    }

    /**
     * 같은 상태를 가진 복사본을 만든다. 해시 중간 상태를 갈라서 계속 쓸 때 유용하다.
     *
     * @return 독립된 복사본
     */
    public KeccakSponge copy() {
        return new KeccakSponge(this);
    }

    /**
     * 율(바이트)을 알려 준다.
     *
     * @return 한 블록의 바이트 수
     */
    public int getRate() {
        return rate;
    }

    /**
     * 짜내는 단계에 들어갔는지 알려 준다.
     *
     * @return 이미 {@link #squeeze(byte[], int, int)} 가 불렸으면 {@code true} (더 이상 흡수할 수 없다)
     */
    public boolean isSqueezing() {
        return squeezing;
    }

    /**
     * 바이트 하나를 흡수한다.
     *
     * @param b 흡수할 바이트
     * @throws IllegalStateException 이미 짜내기를 시작한 경우
     */
    public void absorb(byte b) {
        checkAbsorbing();
        buffer[position++] = b;
        if (position == rate) {
            absorbBuffer();
        }
    }

    /**
     * 바이트 배열의 구간을 흡수한다.
     *
     * @param data 입력 데이터
     * @param offset 시작 위치
     * @param length 길이
     * @throws IllegalStateException 이미 짜내기를 시작한 경우
     * @throws IllegalArgumentException 구간이 배열 범위를 벗어난 경우
     */
    public void absorb(byte[] data, int offset, int length) {
        checkAbsorbing();
        Bytes.checkRange(data.length, offset, length);
        int pos = offset;
        int remaining = length;
        while (remaining > 0) {
            int take = Math.min(rate - position, remaining);
            System.arraycopy(data, pos, buffer, position, take);
            position += take;
            pos += take;
            remaining -= take;
            if (position == rate) {
                absorbBuffer();
            }
        }
    }

    /**
     * 출력을 짜낸다. 처음 불리면 패딩을 적용해 입력을 확정한다. 이어서 불러도 앞 출력에 이어지는 바이트가 나온다.
     *
     * @param out 출력을 쓸 배열
     * @param offset 쓰기 시작 위치
     * @param length 짜낼 바이트 수. 0 도 허용한다.
     * @throws IllegalArgumentException 구간이 배열 범위를 벗어난 경우
     */
    public void squeeze(byte[] out, int offset, int length) {
        Bytes.checkRange(out.length, offset, length);
        if (!squeezing) {
            pad();
        }
        int pos = offset;
        int remaining = length;
        while (remaining > 0) {
            if (position == rate) {
                KeccakF1600.permute(state);
                extractBlock();
            }
            int take = Math.min(rate - position, remaining);
            System.arraycopy(buffer, position, out, pos, take);
            position += take;
            pos += take;
            remaining -= take;
        }
    }

    /**
     * 처음 상태로 되돌린다. 내부 상태와 버퍼는 0 으로 덮어쓴다.
     */
    public void reset() {
        Zeroizer.wipe(state);
        Zeroizer.wipe(buffer);
        position = 0;
        squeezing = false;
    }

    /**
     * 흡수 단계가 아니면 예외를 던진다.
     *
     * @throws IllegalStateException 이미 짜내기를 시작한 경우
     */
    private void checkAbsorbing() {
        if (squeezing) {
            throw new IllegalStateException("이미 출력을 짜내기 시작하여 입력을 더 넣을 수 없다.");
        }
    }

    /**
     * 가득 찬 버퍼를 상태에 XOR 하고 순열을 적용한다.
     */
    private void absorbBuffer() {
        for (int i = 0; i < rate / 8; i++) {
            state[i] ^= Bytes.littleEndianToLong(buffer, i * 8);
        }
        KeccakF1600.permute(state);
        position = 0;
    }

    /**
     * pad10*1 패딩을 적용해 마지막 블록을 흡수하고 짜내기 단계로 넘어간다.
     */
    private void pad() {
        for (int i = position; i < rate; i++) {
            buffer[i] = 0;
        }
        buffer[position] ^= (byte) suffix;
        buffer[rate - 1] ^= (byte) 0x80;
        for (int i = 0; i < rate / 8; i++) {
            state[i] ^= Bytes.littleEndianToLong(buffer, i * 8);
        }
        KeccakF1600.permute(state);
        squeezing = true;
        extractBlock();
    }

    /**
     * 상태의 앞 {@code rate} 바이트를 버퍼로 꺼내고 위치를 처음으로 돌린다.
     */
    private void extractBlock() {
        for (int i = 0; i < rate / 8; i++) {
            Bytes.longToLittleEndian(state[i], buffer, i * 8);
        }
        position = 0;
    }
}
