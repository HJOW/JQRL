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
package org.duckdns.hjow.jqrl.sign.mldsa;

/**
 * ML-DSA 의 파라미터 셋이다. (FIPS 204 의 Table 1) 기본은 {@link #ML_DSA_65} 이다.
 * <table border="1" summary="파라미터 셋">
 * <tr><th>이름</th><th>보안 범주</th><th>(k, l)</th><th>공개키</th><th>개인키(확장)</th><th>서명</th></tr>
 * <tr><td>ML-DSA-44</td><td>2</td><td>(4, 4)</td><td>1312</td><td>2560</td><td>2420</td></tr>
 * <tr><td>ML-DSA-65</td><td>3</td><td>(6, 5)</td><td>1952</td><td>4032</td><td>3309</td></tr>
 * <tr><td>ML-DSA-87</td><td>5</td><td>(8, 7)</td><td>2592</td><td>4896</td><td>4627</td></tr>
 * </table>
 */
public enum MlDsaParameterSet {

    /**
     * ML-DSA-44 (NIST 보안 범주 2).
     */
    ML_DSA_44("ML-DSA-44", "2.16.840.1.101.3.4.3.17", 4, 4, 2, 39, 128, 1 << 17, (8380417 - 1) / 88, 80),

    /**
     * ML-DSA-65 (NIST 보안 범주 3). 권장 기본값이다.
     */
    ML_DSA_65("ML-DSA-65", "2.16.840.1.101.3.4.3.18", 6, 5, 4, 49, 192, 1 << 19, (8380417 - 1) / 32, 55),

    /**
     * ML-DSA-87 (NIST 보안 범주 5).
     */
    ML_DSA_87("ML-DSA-87", "2.16.840.1.101.3.4.3.19", 8, 7, 2, 60, 256, 1 << 19, (8380417 - 1) / 32, 75);

    /**
     * 개인키 시드({@code ξ})의 길이(바이트)이다.
     */
    public static final int SEED_LENGTH = 32;

    /**
     * 표준 이름이다.
     */
    private final String name;

    /**
     * 알고리즘 OID 이다.
     */
    private final String oid;

    /**
     * 행렬의 행 수 k 이다.
     */
    private final int k;

    /**
     * 행렬의 열 수 l 이다.
     */
    private final int l;

    /**
     * 비밀 계수의 범위 η 이다.
     */
    private final int eta;

    /**
     * 챌린지 다항식에서 0 이 아닌 계수의 개수 τ 이다.
     */
    private final int tau;

    /**
     * 충돌 강도 λ(비트)이다.
     */
    private final int lambda;

    /**
     * 마스킹 범위 γ1 이다.
     */
    private final int gamma1;

    /**
     * 하위 비트 반올림 범위 γ2 이다.
     */
    private final int gamma2;

    /**
     * 힌트의 최대 개수 ω 이다.
     */
    private final int omega;

    /**
     * {@code 2 * γ2} 로 나누는 곱셈 상수이다. {@code floor(a / (2 * γ2)) = (a * magic) >>> 48} 이 {@code a < 2^23} 에서 정확하다.
     */
    private final long divisorMagic;

    /**
     * 파라미터 셋을 만든다.
     *
     * @param name 표준 이름
     * @param oid 알고리즘 OID
     * @param k 행 수
     * @param l 열 수
     * @param eta η
     * @param tau τ
     * @param lambda λ
     * @param gamma1 γ1
     * @param gamma2 γ2
     * @param omega ω
     */
    private MlDsaParameterSet(String name, String oid, int k, int l, int eta, int tau, int lambda, int gamma1,
            int gamma2, int omega) {
        this.name = name;
        this.oid = oid;
        this.k = k;
        this.l = l;
        this.eta = eta;
        this.tau = tau;
        this.lambda = lambda;
        this.gamma1 = gamma1;
        this.gamma2 = gamma2;
        this.omega = omega;
        this.divisorMagic = (1L << 48) / (2L * gamma2) + 1;
    }

    /**
     * 표준 이름을 알려 준다.
     *
     * @return 이름 (예 : {@code "ML-DSA-65"})
     */
    public String getName() {
        return name;
    }

    /**
     * 알고리즘 OID 를 알려 준다.
     *
     * @return 점으로 구분한 OID 문자열
     */
    public String getOid() {
        return oid;
    }

    /**
     * 행렬의 행 수 k 를 알려 준다.
     *
     * @return k
     */
    public int getK() {
        return k;
    }

    /**
     * 행렬의 열 수 l 을 알려 준다.
     *
     * @return l
     */
    public int getL() {
        return l;
    }

    /**
     * 비밀 계수의 범위 η 를 알려 준다.
     *
     * @return η
     */
    public int getEta() {
        return eta;
    }

    /**
     * 챌린지 다항식의 0 이 아닌 계수 수 τ 를 알려 준다.
     *
     * @return τ
     */
    public int getTau() {
        return tau;
    }

    /**
     * 충돌 강도 λ 를 알려 준다.
     *
     * @return λ(비트)
     */
    public int getLambda() {
        return lambda;
    }

    /**
     * 마스킹 범위 γ1 을 알려 준다.
     *
     * @return γ1
     */
    public int getGamma1() {
        return gamma1;
    }

    /**
     * 하위 비트 반올림 범위 γ2 를 알려 준다.
     *
     * @return γ2
     */
    public int getGamma2() {
        return gamma2;
    }

    /**
     * 힌트의 최대 개수 ω 를 알려 준다.
     *
     * @return ω
     */
    public int getOmega() {
        return omega;
    }

    /**
     * {@code β = τ * η} 를 알려 준다.
     *
     * @return β
     */
    public int getBeta() {
        return tau * eta;
    }

    /**
     * {@code 2 * γ2} 로 나누는 곱셈 상수를 알려 준다. 내부 계산용이다.
     *
     * @return 곱셈 상수
     */
    long getDivisorMagic() {
        return divisorMagic;
    }

    /**
     * 서명의 챌린지 해시 {@code c̃} 의 길이를 알려 준다.
     *
     * @return {@code λ / 4} 바이트
     */
    public int getChallengeLength() {
        return lambda / 4;
    }

    /**
     * 공개키의 길이를 알려 준다.
     *
     * @return {@code 32 + 320 * k} 바이트
     */
    public int getPublicKeyLength() {
        return 32 + 320 * k;
    }

    /**
     * 확장 개인키의 길이를 알려 준다.
     *
     * @return 개인키 바이트 수
     */
    public int getPrivateKeyLength() {
        return 128 + 32 * ((k + l) * (eta == 2 ? 3 : 4) + 13 * k);
    }

    /**
     * 서명의 길이를 알려 준다.
     *
     * @return 서명 바이트 수
     */
    public int getSignatureLength() {
        return lambda / 4 + 32 * l * (gamma1 == (1 << 17) ? 18 : 20) + omega + k;
    }

    /**
     * 이름(대소문자와 {@code -}, {@code _} 를 구분하지 않음)이나 OID 로 파라미터 셋을 찾는다.
     *
     * @param nameOrOid 이름 또는 OID 문자열 (예 : {@code "ML-DSA-65"}, {@code "mldsa65"}, {@code "OID.2.16.840.1.101.3.4.3.18"})
     * @return 찾은 파라미터 셋. 없으면 {@code null}
     */
    public static MlDsaParameterSet find(String nameOrOid) {
        if (nameOrOid == null) {
            return null;
        }
        String key = nameOrOid.toUpperCase(java.util.Locale.ENGLISH).replace("-", "").replace("_", "");
        if (key.startsWith("OID.")) {
            key = key.substring(4);
        }
        MlDsaParameterSet[] all = values();
        for (int i = 0; i < all.length; i++) {
            if (all[i].name.replace("-", "").equals(key) || all[i].oid.equals(key)) {
                return all[i];
            }
        }
        return null;
    }
}
