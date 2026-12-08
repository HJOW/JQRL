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
package org.duckdns.hjow.jqrl.util;

/**
 * 크기가 늘어나는 바이트 버퍼이다. {@code java.io.ByteArrayOutputStream} 과 비슷하지만, 비울 때와 늘릴 때 이전 배열을 0 으로 덮어쓴다.
 * 암호기와 서명기가 {@code doFinal}, {@code sign} 때까지 입력을 모아 둘 때 쓴다. 입력이 민감할 수 있기 때문이다.
 * <pre>
 * SecureBuffer buffer = new SecureBuffer();
 * buffer.write(data, 0, data.length);
 * byte[] all = buffer.toByteArray();     // 복사본. 쓴 뒤 호출한 쪽에서 지운다.
 * buffer.reset();                        // 내부 배열을 0 으로 덮어쓴다.
 * </pre>
 * 이 객체는 스레드에 안전하지 않다.
 */
public final class SecureBuffer {

    /**
     * 처음 배열 크기이다.
     */
    private static final int INITIAL_CAPACITY = 64;

    /**
     * 내용을 담은 배열이다.
     */
    private byte[] data = new byte[INITIAL_CAPACITY];

    /**
     * 채워진 길이이다.
     */
    private int size;

    /**
     * 빈 버퍼를 만든다.
     */
    public SecureBuffer() {
    }

    /**
     * 바이트 배열의 구간을 뒤에 붙인다.
     *
     * @param src 원본 배열
     * @param offset 시작 위치
     * @param length 길이
     * @throws IllegalArgumentException 구간이 배열 범위를 벗어난 경우
     */
    public void write(byte[] src, int offset, int length) {
        Bytes.checkRange(src.length, offset, length);
        ensureCapacity(size + length);
        System.arraycopy(src, offset, data, size, length);
        size += length;
    }

    /**
     * 바이트 하나를 뒤에 붙인다.
     *
     * @param b 바이트
     */
    public void write(int b) {
        ensureCapacity(size + 1);
        data[size++] = (byte) b;
    }

    /**
     * 지금까지 모은 내용의 복사본을 돌려준다.
     *
     * @return 복사본. 민감한 내용이면 쓴 뒤 {@link Zeroizer#wipe(byte[])} 로 지운다.
     */
    public byte[] toByteArray() {
        byte[] out = new byte[size];
        System.arraycopy(data, 0, out, 0, size);
        return out;
    }

    /**
     * 지금까지 모은 길이를 알려 준다.
     *
     * @return 길이(바이트)
     */
    public int size() {
        return size;
    }

    /**
     * 내용을 비운다. 내부 배열은 0 으로 덮어쓴다.
     */
    public void reset() {
        Zeroizer.wipe(data);
        size = 0;
    }

    /**
     * 배열이 {@code needed} 바이트를 담을 수 있게 한다. 늘릴 때 이전 배열은 0 으로 덮어쓴다.
     *
     * @param needed 필요한 크기
     */
    private void ensureCapacity(int needed) {
        if (needed <= data.length) {
            return;
        }
        int capacity = Math.max(needed, data.length * 2);
        byte[] bigger = new byte[capacity];
        System.arraycopy(data, 0, bigger, 0, size);
        Zeroizer.wipe(data);
        data = bigger;
    }
}
