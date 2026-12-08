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

import java.security.MessageDigest;

/**
 * Keccak 스펀지 기반 해시의 {@link MessageDigest} 구현이다. SHA3-224/256/384/512 와 SHAKE128/256(고정 길이 출력)을 제공한다.
 * <p>
 * 하위 클래스는 {@link Sha3_224}, {@link Sha3_256}, {@link Sha3_384}, {@link Sha3_512}, {@link Shake128}, {@link Shake256} 이다.
 * 모두 {@link MessageDigest} 이므로 {@code JqrlProvider} 를 등록하지 않아도 직접 만들어 쓸 수 있다.
 * </p>
 * <pre>
 * MessageDigest md = new KeccakDigest.Sha3_256();
 * byte[] hash = md.digest(data);
 *
 * // Provider 를 등록해서 이름으로 꺼내 쓸 수도 있다.
 * JqrlProvider.install();
 * MessageDigest md2 = MessageDigest.getInstance("SHA3-256", "JQRL");
 * </pre>
 * <p>
 * SHAKE 의 임의 길이 출력(XOF)이 필요하면 {@link Shake} 를 쓴다. 이 객체는 스레드에 안전하지 않다.
 * </p>
 */
public abstract class KeccakDigest extends MessageDigest implements Cloneable {

    /**
     * SHA-3 해시의 도메인 구분 접미사이다. (FIPS 202 : 메시지 뒤에 비트 01 을 붙이고 패딩 시작 비트 1 을 이어 붙인 값)
     */
    static final int SUFFIX_SHA3 = 0x06;

    /**
     * SHAKE 의 도메인 구분 접미사이다. (FIPS 202 : 메시지 뒤에 비트 1111 을 붙이고 패딩 시작 비트 1 을 이어 붙인 값)
     */
    static final int SUFFIX_SHAKE = 0x1F;

    /**
     * 해시 출력 길이(바이트)이다.
     */
    private final int outputLength;

    /**
     * 내부 스펀지이다. 복제할 때 새 객체로 바뀌므로 final 이 아니다.
     */
    private KeccakSponge sponge;

    /**
     * 해시 객체를 만든다. 하위 클래스에서만 부른다.
     *
     * @param algorithm 알고리즘 이름 (예 : {@code "SHA3-256"})
     * @param rateBytes 스펀지의 율(바이트). 보안 강도(비트) 기준으로 {@code 200 - 2 * 강도 / 8} 이다.
     * @param suffix 도메인 구분 접미사
     * @param outputLength 출력 길이(바이트)
     */
    protected KeccakDigest(String algorithm, int rateBytes, int suffix, int outputLength) {
        super(algorithm);
        this.outputLength = outputLength;
        this.sponge = new KeccakSponge(rateBytes, suffix);
    }

    /**
     * 율(바이트)을 알려 준다. HMAC 의 블록 크기로 쓴다.
     *
     * @return 율(바이트)
     */
    public int getRate() {
        return sponge.getRate();
    }

    /**
     * 바이트 하나를 입력한다.
     *
     * @param input 입력 바이트
     */
    @Override
    protected void engineUpdate(byte input) {
        sponge.absorb(input);
    }

    /**
     * 바이트 배열의 구간을 입력한다.
     *
     * @param input 입력 배열
     * @param offset 시작 위치
     * @param len 길이
     */
    @Override
    protected void engineUpdate(byte[] input, int offset, int len) {
        sponge.absorb(input, offset, len);
    }

    /**
     * 해시를 완성해 반환하고 처음 상태로 되돌린다.
     *
     * @return 해시 값 ({@link #getDigestLength()} 바이트)
     */
    @Override
    protected byte[] engineDigest() {
        byte[] out = new byte[outputLength];
        sponge.squeeze(out, 0, outputLength);
        sponge.reset();
        return out;
    }

    /**
     * 처음 상태로 되돌린다.
     */
    @Override
    protected void engineReset() {
        sponge.reset();
    }

    /**
     * 해시 출력 길이를 알려 준다.
     *
     * @return 출력 길이(바이트)
     */
    @Override
    protected int engineGetDigestLength() {
        return outputLength;
    }

    /**
     * 중간 상태까지 그대로 복제한다.
     *
     * @return 독립된 복사본
     * @throws CloneNotSupportedException 복제할 수 없는 경우 (이 클래스에서는 발생하지 않는다)
     */
    @Override
    public Object clone() throws CloneNotSupportedException {
        KeccakDigest copy = (KeccakDigest) super.clone();
        copy.sponge = sponge.copy();
        return copy;
    }

    /**
     * SHA3-224 (출력 28바이트, 보안 강도 112비트) 이다. OID 는 {@code 2.16.840.1.101.3.4.2.7} 이다.
     */
    public static final class Sha3_224 extends KeccakDigest {
        /**
         * SHA3-224 해시 객체를 만든다.
         */
        public Sha3_224() {
            super("SHA3-224", 144, SUFFIX_SHA3, 28);
        }
    }

    /**
     * SHA3-256 (출력 32바이트, 보안 강도 128비트) 이다. OID 는 {@code 2.16.840.1.101.3.4.2.8} 이다.
     */
    public static final class Sha3_256 extends KeccakDigest {
        /**
         * SHA3-256 해시 객체를 만든다.
         */
        public Sha3_256() {
            super("SHA3-256", 136, SUFFIX_SHA3, 32);
        }
    }

    /**
     * SHA3-384 (출력 48바이트, 보안 강도 192비트) 이다. OID 는 {@code 2.16.840.1.101.3.4.2.9} 이다.
     */
    public static final class Sha3_384 extends KeccakDigest {
        /**
         * SHA3-384 해시 객체를 만든다.
         */
        public Sha3_384() {
            super("SHA3-384", 104, SUFFIX_SHA3, 48);
        }
    }

    /**
     * SHA3-512 (출력 64바이트, 보안 강도 256비트) 이다. OID 는 {@code 2.16.840.1.101.3.4.2.10} 이다.
     */
    public static final class Sha3_512 extends KeccakDigest {
        /**
         * SHA3-512 해시 객체를 만든다.
         */
        public Sha3_512() {
            super("SHA3-512", 72, SUFFIX_SHA3, 64);
        }
    }

    /**
     * SHAKE128 을 32바이트(256비트)로 고정해 쓰는 해시이다. 이름은 {@code "SHAKE128-256"} 이다.
     * 다른 길이가 필요하면 {@link Shake} 를 쓴다. OID 는 {@code 2.16.840.1.101.3.4.2.11} 이다.
     */
    public static final class Shake128 extends KeccakDigest {
        /**
         * 출력 32바이트의 SHAKE128 해시 객체를 만든다.
         */
        public Shake128() {
            super("SHAKE128-256", 168, SUFFIX_SHAKE, 32);
        }
    }

    /**
     * SHAKE256 을 64바이트(512비트)로 고정해 쓰는 해시이다. 이름은 {@code "SHAKE256-512"} 이다.
     * 다른 길이가 필요하면 {@link Shake} 를 쓴다. OID 는 {@code 2.16.840.1.101.3.4.2.12} 이다.
     */
    public static final class Shake256 extends KeccakDigest {
        /**
         * 출력 64바이트의 SHAKE256 해시 객체를 만든다.
         */
        public Shake256() {
            super("SHAKE256-512", 136, SUFFIX_SHAKE, 64);
        }
    }
}
