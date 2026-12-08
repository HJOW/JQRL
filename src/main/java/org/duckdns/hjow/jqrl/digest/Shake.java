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
 * SHAKE128 / SHAKE256 의 임의 길이 출력(XOF, eXtendable-Output Function) API 이다. (FIPS 202)
 * <p>
 * 입력을 {@code update} 로 넣은 뒤 {@code squeeze} 로 원하는 길이만큼 꺼낸다.
 * {@code squeeze} 를 여러 번 불러도 앞 출력에 이어지는 바이트가 나오므로, 한 번에 길게 꺼낸 것과 결과가 같다.
 * 한 번 {@code squeeze} 를 부르면 입력을 더 넣을 수 없다. {@link #reset()} 으로 처음부터 다시 쓸 수 있다.
 * </p>
 * <pre>
 * Shake xof = Shake.shake256();
 * xof.update(seed);
 * byte[] out = xof.squeeze(136);      // 136바이트
 * byte[] more = xof.squeeze(10);      // 이어서 10바이트
 *
 * byte[] oneShot = Shake.shake128(data, 64);   // 한 번에 계산
 * </pre>
 * <p>
 * 이 객체는 스레드에 안전하지 않다.
 * </p>
 */
public final class Shake {

    /**
     * SHAKE128 의 율(바이트)이다. (1600 - 2 * 128) / 8
     */
    private static final int RATE_128 = 168;

    /**
     * SHAKE256 의 율(바이트)이다. (1600 - 2 * 256) / 8
     */
    private static final int RATE_256 = 136;

    /**
     * 내부 스펀지이다.
     */
    private final KeccakSponge sponge;

    /**
     * 율을 지정해 만든다.
     *
     * @param rateBytes 스펀지의 율(바이트)
     */
    private Shake(int rateBytes) {
        this.sponge = new KeccakSponge(rateBytes, KeccakDigest.SUFFIX_SHAKE);
    }

    /**
     * 복사 생성자이다.
     *
     * @param other 복제할 객체
     */
    private Shake(Shake other) {
        this.sponge = other.sponge.copy();
    }

    /**
     * SHAKE128 객체를 만든다. 보안 강도는 128비트이다.
     *
     * @return 새 SHAKE128 객체
     */
    public static Shake shake128() {
        return new Shake(RATE_128);
    }

    /**
     * SHAKE256 객체를 만든다. 보안 강도는 256비트이다.
     *
     * @return 새 SHAKE256 객체
     */
    public static Shake shake256() {
        return new Shake(RATE_256);
    }

    /**
     * 한 번에 SHAKE128 출력을 계산한다.
     *
     * @param data 입력 데이터
     * @param outputLength 출력 길이(바이트). 0 이상이어야 한다.
     * @return {@code outputLength} 바이트의 출력
     * @throws IllegalArgumentException 출력 길이가 음수인 경우
     */
    public static byte[] shake128(byte[] data, int outputLength) {
        return shake128().update(data).squeeze(outputLength);
    }

    /**
     * 한 번에 SHAKE256 출력을 계산한다.
     *
     * @param data 입력 데이터
     * @param outputLength 출력 길이(바이트). 0 이상이어야 한다.
     * @return {@code outputLength} 바이트의 출력
     * @throws IllegalArgumentException 출력 길이가 음수인 경우
     */
    public static byte[] shake256(byte[] data, int outputLength) {
        return shake256().update(data).squeeze(outputLength);
    }

    /**
     * 바이트 하나를 입력한다.
     *
     * @param b 입력 바이트
     * @return 이 객체 (이어서 호출할 수 있다)
     * @throws IllegalStateException 이미 {@code squeeze} 를 부른 경우
     */
    public Shake update(byte b) {
        sponge.absorb(b);
        return this;
    }

    /**
     * 바이트 배열 전체를 입력한다.
     *
     * @param data 입력 데이터
     * @return 이 객체 (이어서 호출할 수 있다)
     * @throws IllegalStateException 이미 {@code squeeze} 를 부른 경우
     */
    public Shake update(byte[] data) {
        sponge.absorb(data, 0, data.length);
        return this;
    }

    /**
     * 바이트 배열의 구간을 입력한다.
     *
     * @param data 입력 데이터
     * @param offset 시작 위치
     * @param length 길이
     * @return 이 객체 (이어서 호출할 수 있다)
     * @throws IllegalStateException 이미 {@code squeeze} 를 부른 경우
     * @throws IllegalArgumentException 구간이 배열 범위를 벗어난 경우
     */
    public Shake update(byte[] data, int offset, int length) {
        sponge.absorb(data, offset, length);
        return this;
    }

    /**
     * 출력을 새 배열로 꺼낸다. 이어서 부르면 앞 출력에 이어지는 바이트가 나온다.
     *
     * @param length 꺼낼 바이트 수. 0 이상이어야 한다.
     * @return {@code length} 바이트의 출력
     * @throws IllegalArgumentException 길이가 음수인 경우
     */
    public byte[] squeeze(int length) {
        if (length < 0) {
            throw new IllegalArgumentException("출력 길이는 0 이상이어야 한다 : " + length);
        }
        byte[] out = new byte[length];
        sponge.squeeze(out, 0, length);
        return out;
    }

    /**
     * 출력을 주어진 배열 구간에 꺼낸다. 이어서 부르면 앞 출력에 이어지는 바이트가 나온다.
     *
     * @param out 출력을 쓸 배열
     * @param offset 쓰기 시작 위치
     * @param length 꺼낼 바이트 수
     * @throws IllegalArgumentException 구간이 배열 범위를 벗어난 경우
     */
    public void squeeze(byte[] out, int offset, int length) {
        sponge.squeeze(out, offset, length);
    }

    /**
     * 처음 상태로 되돌려 새 입력을 받을 수 있게 한다.
     *
     * @return 이 객체 (이어서 호출할 수 있다)
     */
    public Shake reset() {
        sponge.reset();
        return this;
    }

    /**
     * 중간 상태까지 그대로 복제한다.
     *
     * @return 독립된 복사본
     */
    public Shake copy() {
        return new Shake(this);
    }
}
