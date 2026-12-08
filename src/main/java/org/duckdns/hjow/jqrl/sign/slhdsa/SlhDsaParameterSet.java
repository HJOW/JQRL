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

/**
 * SLH-DSA 의 파라미터 셋 12종이다. (FIPS 205 의 Table 2) 이름은 {@code SLH-DSA-해시계열-보안강도(비트)-s|f} 이다.
 * <ul>
 * <li>해시 계열 : {@code SHA2}(SHA-256, SHA-512, HMAC, MGF1) 또는 {@code SHAKE}(SHAKE256)</li>
 * <li>{@code s} : 작은 서명(small). 서명 크기가 작고 서명 생성이 느리다.</li>
 * <li>{@code f} : 빠른 서명(fast). 서명 생성이 빠르고 서명이 크다.</li>
 * </ul>
 * <table border="1" summary="파라미터 셋">
 * <tr><th>보안 강도</th><th>공개키</th><th>개인키</th><th>서명(s)</th><th>서명(f)</th></tr>
 * <tr><td>128비트</td><td>32</td><td>64</td><td>7856</td><td>17088</td></tr>
 * <tr><td>192비트</td><td>48</td><td>96</td><td>16224</td><td>35664</td></tr>
 * <tr><td>256비트</td><td>64</td><td>128</td><td>29792</td><td>49856</td></tr>
 * </table>
 */
public enum SlhDsaParameterSet {

    /**
     * SLH-DSA-SHA2-128s (SHA-2 계열, 보안 강도 128비트, 작은 서명(서명 생성이 느림)).
     */
    SLH_DSA_SHA2_128S("SLH-DSA-SHA2-128s", "2.16.840.1.101.3.4.3.20", true, 16, 63, 7, 9, 12, 14, 30),
    /**
     * SLH-DSA-SHA2-128f (SHA-2 계열, 보안 강도 128비트, 빠른 서명(서명이 큼)).
     */
    SLH_DSA_SHA2_128F("SLH-DSA-SHA2-128f", "2.16.840.1.101.3.4.3.21", true, 16, 66, 22, 3, 6, 33, 34),
    /**
     * SLH-DSA-SHA2-192s (SHA-2 계열, 보안 강도 192비트, 작은 서명(서명 생성이 느림)).
     */
    SLH_DSA_SHA2_192S("SLH-DSA-SHA2-192s", "2.16.840.1.101.3.4.3.22", true, 24, 63, 7, 9, 14, 17, 39),
    /**
     * SLH-DSA-SHA2-192f (SHA-2 계열, 보안 강도 192비트, 빠른 서명(서명이 큼)).
     */
    SLH_DSA_SHA2_192F("SLH-DSA-SHA2-192f", "2.16.840.1.101.3.4.3.23", true, 24, 66, 22, 3, 8, 33, 42),
    /**
     * SLH-DSA-SHA2-256s (SHA-2 계열, 보안 강도 256비트, 작은 서명(서명 생성이 느림)).
     */
    SLH_DSA_SHA2_256S("SLH-DSA-SHA2-256s", "2.16.840.1.101.3.4.3.24", true, 32, 64, 8, 8, 14, 22, 47),
    /**
     * SLH-DSA-SHA2-256f (SHA-2 계열, 보안 강도 256비트, 빠른 서명(서명이 큼)).
     */
    SLH_DSA_SHA2_256F("SLH-DSA-SHA2-256f", "2.16.840.1.101.3.4.3.25", true, 32, 68, 17, 4, 9, 35, 49),
    /**
     * SLH-DSA-SHAKE-128s (SHAKE 계열, 보안 강도 128비트, 작은 서명(서명 생성이 느림)).
     */
    SLH_DSA_SHAKE_128S("SLH-DSA-SHAKE-128s", "2.16.840.1.101.3.4.3.26", false, 16, 63, 7, 9, 12, 14, 30),
    /**
     * SLH-DSA-SHAKE-128f (SHAKE 계열, 보안 강도 128비트, 빠른 서명(서명이 큼)).
     */
    SLH_DSA_SHAKE_128F("SLH-DSA-SHAKE-128f", "2.16.840.1.101.3.4.3.27", false, 16, 66, 22, 3, 6, 33, 34),
    /**
     * SLH-DSA-SHAKE-192s (SHAKE 계열, 보안 강도 192비트, 작은 서명(서명 생성이 느림)).
     */
    SLH_DSA_SHAKE_192S("SLH-DSA-SHAKE-192s", "2.16.840.1.101.3.4.3.28", false, 24, 63, 7, 9, 14, 17, 39),
    /**
     * SLH-DSA-SHAKE-192f (SHAKE 계열, 보안 강도 192비트, 빠른 서명(서명이 큼)).
     */
    SLH_DSA_SHAKE_192F("SLH-DSA-SHAKE-192f", "2.16.840.1.101.3.4.3.29", false, 24, 66, 22, 3, 8, 33, 42),
    /**
     * SLH-DSA-SHAKE-256s (SHAKE 계열, 보안 강도 256비트, 작은 서명(서명 생성이 느림)).
     */
    SLH_DSA_SHAKE_256S("SLH-DSA-SHAKE-256s", "2.16.840.1.101.3.4.3.30", false, 32, 64, 8, 8, 14, 22, 47),
    /**
     * SLH-DSA-SHAKE-256f (SHAKE 계열, 보안 강도 256비트, 빠른 서명(서명이 큼)).
     */
    SLH_DSA_SHAKE_256F("SLH-DSA-SHAKE-256f", "2.16.840.1.101.3.4.3.31", false, 32, 68, 17, 4, 9, 35, 49);

    /**
     * 표준 이름이다.
     */
    private final String name;

    /**
     * 알고리즘 OID 이다.
     */
    private final String oid;

    /**
     * SHA2 계열이면 {@code true}, SHAKE 계열이면 {@code false} 이다.
     */
    private final boolean sha2;

    /**
     * 보안 매개변수 n (해시 출력 바이트 수) 이다.
     */
    private final int n;

    /**
     * 하이퍼트리의 전체 높이 h 이다.
     */
    private final int h;

    /**
     * 하이퍼트리의 계층 수 d 이다.
     */
    private final int d;

    /**
     * XMSS 트리 하나의 높이 {@code h' = h / d} 이다.
     */
    private final int hPrime;

    /**
     * FORS 트리의 높이 a 이다.
     */
    private final int a;

    /**
     * FORS 트리의 개수 k 이다.
     */
    private final int k;

    /**
     * 메시지 해시({@code H_msg})의 출력 바이트 수 m 이다.
     */
    private final int m;

    /**
     * 파라미터 셋을 만든다.
     *
     * @param name 표준 이름
     * @param oid 알고리즘 OID
     * @param sha2 SHA2 계열 여부
     * @param n n
     * @param h h
     * @param d d
     * @param hPrime h'
     * @param a a
     * @param k k
     * @param m m
     */
    private SlhDsaParameterSet(String name, String oid, boolean sha2, int n, int h, int d, int hPrime, int a, int k,
            int m) {
        this.name = name;
        this.oid = oid;
        this.sha2 = sha2;
        this.n = n;
        this.h = h;
        this.d = d;
        this.hPrime = hPrime;
        this.a = a;
        this.k = k;
        this.m = m;
    }

    /**
     * 표준 이름을 알려 준다.
     *
     * @return 이름 (예 : {@code "SLH-DSA-SHA2-128s"})
     */
    public String getName() {
        return name;
    }

    /**
     * 알고리즘 OID 를 알려 준다.
     *
     * @return 점으로 구분한 OID 문자열 ({@code 2.16.840.1.101.3.4.3.20} ~ {@code .31})
     */
    public String getOid() {
        return oid;
    }

    /**
     * SHA2 계열인지 알려 준다.
     *
     * @return SHA2 계열이면 {@code true}, SHAKE 계열이면 {@code false}
     */
    public boolean isSha2() {
        return sha2;
    }

    /**
     * 보안 매개변수 n(해시 출력 바이트 수)을 알려 준다.
     *
     * @return 16, 24, 32 중 하나
     */
    public int getN() {
        return n;
    }

    /**
     * 하이퍼트리의 전체 높이 h 를 알려 준다.
     *
     * @return h
     */
    public int getH() {
        return h;
    }

    /**
     * 하이퍼트리의 계층 수 d 를 알려 준다.
     *
     * @return d
     */
    public int getD() {
        return d;
    }

    /**
     * XMSS 트리 하나의 높이 {@code h' = h / d} 를 알려 준다.
     *
     * @return h'
     */
    public int getHPrime() {
        return hPrime;
    }

    /**
     * FORS 트리의 높이 a 를 알려 준다.
     *
     * @return a
     */
    public int getA() {
        return a;
    }

    /**
     * FORS 트리의 개수 k 를 알려 준다.
     *
     * @return k
     */
    public int getK() {
        return k;
    }

    /**
     * 메시지 해시의 출력 바이트 수 m 을 알려 준다.
     *
     * @return m
     */
    public int getM() {
        return m;
    }

    /**
     * WOTS+ 체인의 개수 {@code len = 2n + 3} 을 알려 준다. (w = 16)
     *
     * @return len
     */
    public int getLen() {
        return 2 * n + 3;
    }

    /**
     * 공개키의 길이를 알려 준다.
     *
     * @return {@code 2n} 바이트
     */
    public int getPublicKeyLength() {
        return 2 * n;
    }

    /**
     * 개인키의 길이를 알려 준다.
     *
     * @return {@code 4n} 바이트
     */
    public int getPrivateKeyLength() {
        return 4 * n;
    }

    /**
     * 서명의 길이를 알려 준다.
     *
     * @return {@code (1 + k * (1 + a) + h + d * len) * n} 바이트
     */
    public int getSignatureLength() {
        return (1 + k * (1 + a) + h + d * getLen()) * n;
    }

    /**
     * 이름(대소문자와 {@code -}, {@code _} 를 구분하지 않음)이나 OID 로 파라미터 셋을 찾는다.
     *
     * @param nameOrOid 이름 또는 OID 문자열 (예 : {@code "SLH-DSA-SHA2-128s"}, {@code "slhdsashake256f"}, {@code "OID.2.16.840.1.101.3.4.3.20"})
     * @return 찾은 파라미터 셋. 없으면 {@code null}
     */
    public static SlhDsaParameterSet find(String nameOrOid) {
        if (nameOrOid == null) {
            return null;
        }
        String key = nameOrOid.toUpperCase(java.util.Locale.ENGLISH).replace("-", "").replace("_", "");
        if (key.startsWith("OID.")) {
            key = key.substring(4);
        }
        SlhDsaParameterSet[] all = values();
        for (int i = 0; i < all.length; i++) {
            if (all[i].name.toUpperCase(java.util.Locale.ENGLISH).replace("-", "").equals(key) || all[i].oid.equals(key)) {
                return all[i];
            }
        }
        return null;
    }
}
