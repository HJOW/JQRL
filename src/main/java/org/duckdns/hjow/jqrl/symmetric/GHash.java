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

/**
 * GCM 에서 쓰는 GHASH 함수이다. (NIST SP 800-38D 의 6.4절) GF(2^128) 곱셈을 표 없이 비트 단위로 계산하므로
 * 입력 값에 따라 분기나 메모리 접근이 달라지지 않는다.
 * <p>
 * 사용 순서 : {@link #update(byte[], int, int)} 를 부르면 그 조각을 0 으로 16바이트 배수가 되도록 채워 흡수한다.
 * 추가 인증 데이터와 암호문을 각각 한 번씩 넣은 뒤 {@link #finish(long, long)} 로 길이를 넣어 결과를 얻는다.
 * </p>
 */
final class GHash {

    /**
     * 환원 상수의 상위 64비트이다. (x^128 + x^7 + x^2 + x + 1 에 해당하는 {@code 11100001 || 0^120})
     */
    private static final long REDUCTION = 0xE100000000000000L;

    /**
     * 해시 키 H 의 상위 64비트이다.
     */
    private final long hHigh;

    /**
     * 해시 키 H 의 하위 64비트이다.
     */
    private final long hLow;

    /**
     * 누적값의 상위 64비트이다.
     */
    private long yHigh;

    /**
     * 누적값의 하위 64비트이다.
     */
    private long yLow;

    /**
     * 해시 키로 GHASH 를 만든다.
     *
     * @param h 해시 키 H (16바이트, 보통 AES 로 0 블록을 암호화한 값)
     */
    GHash(byte[] h) {
        this.hHigh = Bytes.bigEndianToLong(h, 0);
        this.hLow = Bytes.bigEndianToLong(h, 8);
    }

    /**
     * 데이터를 흡수한다. 마지막 조각이 16바이트보다 짧으면 0 으로 채운다.
     *
     * @param data 데이터 배열
     * @param offset 시작 위치
     * @param length 길이
     */
    void update(byte[] data, int offset, int length) {
        int pos = offset;
        int end = offset + length;
        while (pos < end) {
            long xHigh;
            long xLow;
            if (end - pos >= 16) {
                xHigh = Bytes.bigEndianToLong(data, pos);
                xLow = Bytes.bigEndianToLong(data, pos + 8);
                pos += 16;
            } else {
                byte[] block = new byte[16];
                System.arraycopy(data, pos, block, 0, end - pos);
                xHigh = Bytes.bigEndianToLong(block, 0);
                xLow = Bytes.bigEndianToLong(block, 8);
                pos = end;
            }
            multiply(yHigh ^ xHigh, yLow ^ xLow);
        }
    }

    /**
     * 추가 인증 데이터와 암호문의 비트 길이를 넣고 결과를 돌려준다.
     *
     * @param aadBytes 추가 인증 데이터의 길이(바이트)
     * @param dataBytes 암호문의 길이(바이트)
     * @return 16바이트 GHASH 값
     */
    byte[] finish(long aadBytes, long dataBytes) {
        multiply(yHigh ^ (aadBytes << 3), yLow ^ (dataBytes << 3));
        byte[] out = new byte[16];
        Bytes.longToBigEndian(yHigh, out, 0);
        Bytes.longToBigEndian(yLow, out, 8);
        return out;
    }

    /**
     * {@code (xHigh || xLow) * H} 를 계산하여 누적값에 저장한다. 비트마다 마스크로 더할지 정하므로 분기가 없다.
     *
     * @param xHigh 피연산자의 상위 64비트
     * @param xLow 피연산자의 하위 64비트
     */
    private void multiply(long xHigh, long xLow) {
        long zHigh = 0;
        long zLow = 0;
        long vHigh = hHigh;
        long vLow = hLow;
        for (int i = 0; i < 128; i++) {
            long bit = i < 64 ? (xHigh >>> (63 - i)) & 1L : (xLow >>> (127 - i)) & 1L;
            long mask = -bit;
            zHigh ^= vHigh & mask;
            zLow ^= vLow & mask;
            long carry = -(vLow & 1L);
            vLow = (vLow >>> 1) | (vHigh << 63);
            vHigh = (vHigh >>> 1) ^ (REDUCTION & carry);
        }
        yHigh = zHigh;
        yLow = zLow;
    }
}
