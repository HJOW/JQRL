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
package org.duckdns.hjow.jqrl.kem;

/**
 * ML-KEM 의 파라미터 셋이다. (FIPS 203 의 8절) 기본은 {@link #ML_KEM_768} 이다.
 * <table border="1" summary="파라미터 셋">
 * <tr><th>이름</th><th>보안 범주</th><th>k</th><th>공개키</th><th>개인키(확장)</th><th>암호문</th></tr>
 * <tr><td>ML-KEM-512</td><td>1</td><td>2</td><td>800</td><td>1632</td><td>768</td></tr>
 * <tr><td>ML-KEM-768</td><td>3</td><td>3</td><td>1184</td><td>2400</td><td>1088</td></tr>
 * <tr><td>ML-KEM-1024</td><td>5</td><td>4</td><td>1568</td><td>3168</td><td>1568</td></tr>
 * </table>
 * 공유 비밀은 모든 셋에서 32바이트이다.
 */
public enum MlKemParameterSet {

    /**
     * ML-KEM-512 (NIST 보안 범주 1).
     */
    ML_KEM_512("ML-KEM-512", "2.16.840.1.101.3.4.4.1", 1, 2, 3, 2, 10, 4),

    /**
     * ML-KEM-768 (NIST 보안 범주 3). 권장 기본값이다.
     */
    ML_KEM_768("ML-KEM-768", "2.16.840.1.101.3.4.4.2", 2, 3, 2, 2, 10, 4),

    /**
     * ML-KEM-1024 (NIST 보안 범주 5).
     */
    ML_KEM_1024("ML-KEM-1024", "2.16.840.1.101.3.4.4.3", 3, 4, 2, 2, 11, 5);

    /**
     * 공유 비밀의 길이(바이트)이다. 모든 파라미터 셋이 같다.
     */
    public static final int SHARED_SECRET_LENGTH = 32;

    /**
     * 개인키 시드({@code d || z})의 길이(바이트)이다.
     */
    public static final int SEED_LENGTH = 64;

    /**
     * 표준 이름이다.
     */
    private final String name;

    /**
     * 알고리즘 OID 이다. (점으로 구분한 문자열)
     */
    private final String oid;

    /**
     * 하이브리드 암호문 헤더에 쓰는 식별 번호이다.
     */
    private final int id;

    /**
     * 모듈 차원 k 이다.
     */
    private final int k;

    /**
     * 비밀과 마스킹 다항식을 만드는 CBD 의 η1 이다.
     */
    private final int eta1;

    /**
     * 오차 다항식을 만드는 CBD 의 η2 이다.
     */
    private final int eta2;

    /**
     * 벡터 u 의 압축 비트 수이다.
     */
    private final int du;

    /**
     * 다항식 v 의 압축 비트 수이다.
     */
    private final int dv;

    /**
     * 파라미터 셋을 만든다.
     *
     * @param name 표준 이름
     * @param oid 알고리즘 OID
     * @param id 식별 번호
     * @param k 모듈 차원
     * @param eta1 η1
     * @param eta2 η2
     * @param du u 의 압축 비트 수
     * @param dv v 의 압축 비트 수
     */
    private MlKemParameterSet(String name, String oid, int id, int k, int eta1, int eta2, int du, int dv) {
        this.name = name;
        this.oid = oid;
        this.id = id;
        this.k = k;
        this.eta1 = eta1;
        this.eta2 = eta2;
        this.du = du;
        this.dv = dv;
    }

    /**
     * 표준 이름을 알려 준다.
     *
     * @return 이름 (예 : {@code "ML-KEM-768"})
     */
    public String getName() {
        return name;
    }

    /**
     * 알고리즘 OID 를 알려 준다.
     *
     * @return 점으로 구분한 OID 문자열 (예 : {@code "2.16.840.1.101.3.4.4.2"})
     */
    public String getOid() {
        return oid;
    }

    /**
     * 하이브리드 암호문 헤더에 쓰는 식별 번호를 알려 준다.
     *
     * @return 1(512), 2(768), 3(1024)
     */
    public int getId() {
        return id;
    }

    /**
     * 모듈 차원 k 를 알려 준다.
     *
     * @return 2, 3, 4 중 하나
     */
    public int getK() {
        return k;
    }

    /**
     * η1 을 알려 준다.
     *
     * @return η1
     */
    public int getEta1() {
        return eta1;
    }

    /**
     * η2 를 알려 준다.
     *
     * @return η2
     */
    public int getEta2() {
        return eta2;
    }

    /**
     * 벡터 u 의 압축 비트 수를 알려 준다.
     *
     * @return du
     */
    public int getDu() {
        return du;
    }

    /**
     * 다항식 v 의 압축 비트 수를 알려 준다.
     *
     * @return dv
     */
    public int getDv() {
        return dv;
    }

    /**
     * 캡슐화 키(공개키)의 길이를 알려 준다.
     *
     * @return {@code 384 * k + 32} 바이트
     */
    public int getEncapsulationKeyLength() {
        return 384 * k + 32;
    }

    /**
     * 역캡슐화 키(확장 개인키)의 길이를 알려 준다.
     *
     * @return {@code 768 * k + 96} 바이트
     */
    public int getDecapsulationKeyLength() {
        return 768 * k + 96;
    }

    /**
     * 암호문의 길이를 알려 준다.
     *
     * @return {@code 32 * (du * k + dv)} 바이트
     */
    public int getCiphertextLength() {
        return 32 * (du * k + dv);
    }

    /**
     * 이름(대소문자와 {@code -}, {@code _} 를 구분하지 않음)이나 OID 로 파라미터 셋을 찾는다.
     *
     * @param nameOrOid 이름 또는 OID 문자열 (예 : {@code "ML-KEM-768"}, {@code "mlkem768"}, {@code "OID.2.16.840.1.101.3.4.4.2"})
     * @return 찾은 파라미터 셋. 없으면 {@code null}
     */
    public static MlKemParameterSet find(String nameOrOid) {
        if (nameOrOid == null) {
            return null;
        }
        String key = nameOrOid.toUpperCase(java.util.Locale.ENGLISH).replace("-", "").replace("_", "");
        if (key.startsWith("OID.")) {
            key = key.substring(4);
        }
        MlKemParameterSet[] all = values();
        for (int i = 0; i < all.length; i++) {
            if (all[i].name.replace("-", "").equals(key) || all[i].oid.equals(key)) {
                return all[i];
            }
        }
        return null;
    }

    /**
     * 하이브리드 암호문 헤더의 식별 번호로 파라미터 셋을 찾는다.
     *
     * @param id 식별 번호 (1, 2, 3)
     * @return 찾은 파라미터 셋. 없으면 {@code null}
     */
    public static MlKemParameterSet findById(int id) {
        MlKemParameterSet[] all = values();
        for (int i = 0; i < all.length; i++) {
            if (all[i].id == id) {
                return all[i];
            }
        }
        return null;
    }
}
