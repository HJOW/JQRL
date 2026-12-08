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

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

import org.duckdns.hjow.jqrl.digest.Hmac;
import org.duckdns.hjow.jqrl.digest.KeccakSponge;
import org.duckdns.hjow.jqrl.util.Bytes;

/**
 * SLH-DSA 가 쓰는 해시 함수 묶음이다. (FIPS 205 의 10절 SHAKE 계열, 11절 SHA2 계열)
 * 파라미터 셋의 해시 계열에 따라 {@link Shake} 또는 {@link Sha2} 구현을 쓴다. 한 객체는 하나의 {@code PK.seed} 에 묶여 있고,
 * 스레드에 안전하지 않다.
 * <p>
 * 주소({@code ADRS})는 32바이트 배열이다. 앞 4바이트가 계층, 4~16바이트가 트리, 16~20바이트가 종류, 나머지 12바이트가 세 개의 워드이다.
 * </p>
 */
abstract class SlhHash {

    /**
     * 보안 매개변수 n 이다.
     */
    protected final int n;

    /**
     * 메시지 해시의 출력 바이트 수 m 이다.
     */
    protected final int m;

    /**
     * 공개 시드이다.
     */
    protected final byte[] pkSeed;

    /**
     * 해시 묶음을 만든다.
     *
     * @param n 보안 매개변수
     * @param m 메시지 해시 출력 길이
     * @param pkSeed 공개 시드 (n 바이트)
     */
    protected SlhHash(int n, int m, byte[] pkSeed) {
        this.n = n;
        this.m = m;
        this.pkSeed = pkSeed.clone();
    }

    /**
     * 파라미터 셋에 맞는 해시 묶음을 만든다.
     *
     * @param set 파라미터 셋
     * @param pkSeed 공개 시드
     * @return 해시 묶음
     */
    static SlhHash create(SlhDsaParameterSet set, byte[] pkSeed) {
        if (set.isSha2()) {
            return new Sha2(set, pkSeed);
        }
        return new Shake(set, pkSeed);
    }

    /**
     * 메시지 해시 {@code H_msg} 이다. 서명의 인덱스와 FORS 메시지 다이제스트를 정하는 {@code m} 바이트를 만든다.
     *
     * @param r 무작위 값 R (n 바이트)
     * @param pkRoot 공개키의 루트 (n 바이트)
     * @param message 메시지 {@code M'}
     * @return m 바이트
     */
    abstract byte[] hMsg(byte[] r, byte[] pkRoot, byte[] message);

    /**
     * 비밀 키 생성 함수 {@code PRF} 이다. 주소에 대응하는 비밀 값 n 바이트를 만든다.
     *
     * @param adrs 주소 (32바이트)
     * @param skSeed 비밀 시드 (n 바이트)
     * @return n 바이트
     */
    abstract byte[] prf(byte[] adrs, byte[] skSeed);

    /**
     * 메시지 무작위 값 생성 함수 {@code PRF_msg} 이다.
     *
     * @param skPrf 비밀 PRF 키 (n 바이트)
     * @param optRand 추가 무작위 값 (n 바이트)
     * @param message 메시지 {@code M'}
     * @return n 바이트
     */
    abstract byte[] prfMsg(byte[] skPrf, byte[] optRand, byte[] message);

    /**
     * 체인 함수 {@code F} 이다. n 바이트 값 하나를 입력으로 받는다.
     *
     * @param adrs 주소 (32바이트)
     * @param m1 입력 (n 바이트)
     * @return n 바이트
     */
    abstract byte[] f(byte[] adrs, byte[] m1);

    /**
     * 두 값을 합치는 함수 {@code H} 이다. (트리의 두 자식 노드를 부모로)
     *
     * @param adrs 주소 (32바이트)
     * @param m2 입력 (2n 바이트)
     * @return n 바이트
     */
    abstract byte[] h(byte[] adrs, byte[] m2);

    /**
     * 여러 값을 하나로 줄이는 함수 {@code T_l} 이다. (WOTS+ 공개키 압축, FORS 루트 압축)
     *
     * @param adrs 주소 (32바이트)
     * @param data 입력 ({@code l * n} 바이트)
     * @return n 바이트
     */
    abstract byte[] t(byte[] adrs, byte[] data);

    /**
     * SHAKE256 기반 구현이다. 모든 함수가 {@code SHAKE256(PK.seed || ADRS || 입력)} 의 앞 부분이다.
     */
    static final class Shake extends SlhHash {

        /**
         * 재사용하는 스펀지이다. (SHAKE256: 율 136바이트)
         */
        private final KeccakSponge sponge = new KeccakSponge(136, 0x1F);

        /**
         * SHAKE 구현을 만든다.
         *
         * @param set 파라미터 셋
         * @param pkSeed 공개 시드
         */
        Shake(SlhDsaParameterSet set, byte[] pkSeed) {
            super(set.getN(), set.getM(), pkSeed);
        }

        /**
         * {@inheritDoc}
         *
         * @param r {@inheritDoc}
         * @param pkRoot {@inheritDoc}
         * @param message {@inheritDoc}
         * @return {@inheritDoc}
         */
        @Override
        byte[] hMsg(byte[] r, byte[] pkRoot, byte[] message) {
            sponge.reset();
            sponge.absorb(r, 0, r.length);
            sponge.absorb(pkSeed, 0, pkSeed.length);
            sponge.absorb(pkRoot, 0, pkRoot.length);
            sponge.absorb(message, 0, message.length);
            byte[] out = new byte[m];
            sponge.squeeze(out, 0, m);
            return out;
        }

        /**
         * {@inheritDoc}
         *
         * @param adrs {@inheritDoc}
         * @param skSeed {@inheritDoc}
         * @return {@inheritDoc}
         */
        @Override
        byte[] prf(byte[] adrs, byte[] skSeed) {
            return squeeze(adrs, skSeed);
        }

        /**
         * {@inheritDoc}
         *
         * @param skPrf {@inheritDoc}
         * @param optRand {@inheritDoc}
         * @param message {@inheritDoc}
         * @return {@inheritDoc}
         */
        @Override
        byte[] prfMsg(byte[] skPrf, byte[] optRand, byte[] message) {
            sponge.reset();
            sponge.absorb(skPrf, 0, skPrf.length);
            sponge.absorb(optRand, 0, optRand.length);
            sponge.absorb(message, 0, message.length);
            byte[] out = new byte[n];
            sponge.squeeze(out, 0, n);
            return out;
        }

        /**
         * {@inheritDoc}
         *
         * @param adrs {@inheritDoc}
         * @param m1 {@inheritDoc}
         * @return {@inheritDoc}
         */
        @Override
        byte[] f(byte[] adrs, byte[] m1) {
            return squeeze(adrs, m1);
        }

        /**
         * {@inheritDoc}
         *
         * @param adrs {@inheritDoc}
         * @param m2 {@inheritDoc}
         * @return {@inheritDoc}
         */
        @Override
        byte[] h(byte[] adrs, byte[] m2) {
            return squeeze(adrs, m2);
        }

        /**
         * {@inheritDoc}
         *
         * @param adrs {@inheritDoc}
         * @param data {@inheritDoc}
         * @return {@inheritDoc}
         */
        @Override
        byte[] t(byte[] adrs, byte[] data) {
            return squeeze(adrs, data);
        }

        /**
         * {@code SHAKE256(PK.seed || ADRS || 입력)} 의 앞 n 바이트를 만든다.
         *
         * @param adrs 주소
         * @param input 입력
         * @return n 바이트
         */
        private byte[] squeeze(byte[] adrs, byte[] input) {
            sponge.reset();
            sponge.absorb(pkSeed, 0, n);
            sponge.absorb(adrs, 0, 32);
            sponge.absorb(input, 0, input.length);
            byte[] out = new byte[n];
            sponge.squeeze(out, 0, n);
            return out;
        }
    }

    /**
     * SHA-2 기반 구현이다. {@code F}, {@code PRF} 는 모든 보안 강도에서 SHA-256 을 쓰고,
     * 나머지({@code H}, {@code T_l}, {@code H_msg}, {@code PRF_msg})는 128비트 강도에서 SHA-256, 192와 256비트 강도에서 SHA-512 를 쓴다.
     * 주소는 22바이트로 압축해서 쓴다.
     */
    static final class Sha2 extends SlhHash {

        /**
         * SHA-256 계산기이다.
         */
        private final MessageDigest sha256;

        /**
         * 큰 해시(H, T_l, H_msg)용 계산기이다. 128비트 강도에서는 {@link #sha256} 과 같은 객체이다.
         */
        private final MessageDigest wide;

        /**
         * {@code PK.seed} 를 SHA-256 블록(64바이트)이 되도록 0 으로 채운 값이다.
         */
        private final byte[] seedPad256;

        /**
         * {@code PK.seed} 를 큰 해시의 블록 크기가 되도록 0 으로 채운 값이다. (SHA-256 이면 64바이트, SHA-512 이면 128바이트)
         */
        private final byte[] seedPadWide;

        /**
         * 큰 해시의 HMAC 알고리즘 이름이다.
         */
        private final String hmacName;

        /**
         * SHA-2 구현을 만든다.
         *
         * @param set 파라미터 셋
         * @param pkSeed 공개 시드
         * @throws IllegalStateException 이 JDK 에 SHA-256 이나 SHA-512 가 없는 경우
         */
        Sha2(SlhDsaParameterSet set, byte[] pkSeed) {
            super(set.getN(), set.getM(), pkSeed);
            try {
                this.sha256 = MessageDigest.getInstance("SHA-256");
                this.wide = set.getN() == 16 ? sha256 : MessageDigest.getInstance("SHA-512");
            } catch (NoSuchAlgorithmException e) {
                throw new IllegalStateException("이 JDK 에 SHA-2 해시가 없다.");
            }
            this.seedPad256 = new byte[64];
            System.arraycopy(pkSeed, 0, seedPad256, 0, n);
            int wideBlock = set.getN() == 16 ? 64 : 128;
            this.seedPadWide = new byte[wideBlock];
            System.arraycopy(pkSeed, 0, seedPadWide, 0, n);
            this.hmacName = set.getN() == 16 ? "HmacSHA256" : "HmacSHA512";
        }

        /**
         * {@inheritDoc}
         *
         * @param r {@inheritDoc}
         * @param pkRoot {@inheritDoc}
         * @param message {@inheritDoc}
         * @return {@inheritDoc}
         */
        @Override
        byte[] hMsg(byte[] r, byte[] pkRoot, byte[] message) {
            wide.reset();
            wide.update(r);
            wide.update(pkSeed);
            wide.update(pkRoot);
            wide.update(message);
            byte[] inner = wide.digest();
            return mgf1(Bytes.concat(r, pkSeed, inner), m);
        }

        /**
         * {@inheritDoc}
         *
         * @param adrs {@inheritDoc}
         * @param skSeed {@inheritDoc}
         * @return {@inheritDoc}
         */
        @Override
        byte[] prf(byte[] adrs, byte[] skSeed) {
            return truncated(sha256, seedPad256, adrs, skSeed);
        }

        /**
         * {@inheritDoc}
         *
         * @param skPrf {@inheritDoc}
         * @param optRand {@inheritDoc}
         * @param message {@inheritDoc}
         * @return {@inheritDoc}
         */
        @Override
        byte[] prfMsg(byte[] skPrf, byte[] optRand, byte[] message) {
            try {
                Hmac hmac = Hmac.getInstance(hmacName, skPrf);
                hmac.update(optRand);
                hmac.update(message);
                byte[] full = hmac.doFinal();
                hmac.destroy();
                return Bytes.slice(full, 0, n);
            } catch (NoSuchAlgorithmException e) {
                throw new IllegalStateException("이 JDK 에 SHA-2 해시가 없다.");
            }
        }

        /**
         * {@inheritDoc}
         *
         * @param adrs {@inheritDoc}
         * @param m1 {@inheritDoc}
         * @return {@inheritDoc}
         */
        @Override
        byte[] f(byte[] adrs, byte[] m1) {
            return truncated(sha256, seedPad256, adrs, m1);
        }

        /**
         * {@inheritDoc}
         *
         * @param adrs {@inheritDoc}
         * @param m2 {@inheritDoc}
         * @return {@inheritDoc}
         */
        @Override
        byte[] h(byte[] adrs, byte[] m2) {
            return truncated(wide, seedPadWide, adrs, m2);
        }

        /**
         * {@inheritDoc}
         *
         * @param adrs {@inheritDoc}
         * @param data {@inheritDoc}
         * @return {@inheritDoc}
         */
        @Override
        byte[] t(byte[] adrs, byte[] data) {
            return truncated(wide, seedPadWide, adrs, data);
        }

        /**
         * {@code Trunc_n(해시(PK.seed || 0 채움 || ADRSc || 입력))} 을 계산한다.
         *
         * @param digest 해시 계산기
         * @param pad 0 으로 채운 공개 시드
         * @param adrs 주소 (32바이트)
         * @param input 입력
         * @return n 바이트
         */
        private byte[] truncated(MessageDigest digest, byte[] pad, byte[] adrs, byte[] input) {
            digest.reset();
            digest.update(pad);
            digest.update(adrs[3]);
            digest.update(adrs, 8, 8);
            digest.update(adrs[19]);
            digest.update(adrs, 20, 12);
            digest.update(input);
            byte[] full = digest.digest();
            return Bytes.slice(full, 0, n);
        }

        /**
         * MGF1 (RFC 8017) 이다. 큰 해시로 {@code length} 바이트를 만든다.
         *
         * @param seed 시드
         * @param length 출력 길이
         * @return 출력
         */
        private byte[] mgf1(byte[] seed, int length) {
            byte[] out = new byte[length];
            int done = 0;
            for (int counter = 0; done < length; counter++) {
                wide.reset();
                wide.update(seed);
                wide.update(Bytes.intToBigEndian(counter));
                byte[] block = wide.digest();
                int take = Math.min(block.length, length - done);
                System.arraycopy(block, 0, out, done, take);
                done += take;
            }
            return out;
        }
    }
}
