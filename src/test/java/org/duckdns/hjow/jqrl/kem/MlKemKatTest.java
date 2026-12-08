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

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.Charset;
import java.util.ArrayList;
import java.util.List;

import org.duckdns.hjow.jqrl.util.Bytes;
import org.duckdns.hjow.jqrl.util.Hex;
import org.junit.BeforeClass;
import org.junit.Test;

/**
 * NIST ACVP 의 ML-KEM 시험 벡터(FIPS 203)로 {@link MlKem} 을 검증하는 테스트이다.
 * 벡터 파일은 {@code src/test/resources/mlkem/acvp-mlkem.txt} 이며 출처는 그 파일의 머리말에 있다.
 */
public class MlKemKatTest {

    /**
     * 읽어 들인 벡터 줄이다. ({@code #} 로 시작하는 주석과 빈 줄은 뺀다.)
     */
    private static final List<String[]> LINES = new ArrayList<String[]>();

    /**
     * JUnit 이 테스트 인스턴스를 만들 때 사용하는 기본 생성자이다. 직접 호출하지 않는다.
     */
    public MlKemKatTest() {
    }

    /**
     * 벡터 파일을 한 번만 읽는다.
     *
     * @throws Exception 파일을 읽지 못한 경우
     */
    @BeforeClass
    public static void load() throws Exception {
        InputStream in = MlKemKatTest.class.getResourceAsStream("/mlkem/acvp-mlkem.txt");
        assertTrue("벡터 파일이 없다.", in != null);
        BufferedReader reader = new BufferedReader(new InputStreamReader(in, Charset.forName("UTF-8")));
        try {
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.length() == 0 || line.charAt(0) == '#') {
                    continue;
                }
                LINES.add(line.split(" "));
            }
        } finally {
            reader.close();
        }
    }

    /**
     * 파라미터 셋 이름으로 셋을 찾는다.
     *
     * @param name 이름
     * @return 파라미터 셋
     */
    private static MlKemParameterSet set(String name) {
        MlKemParameterSet s = MlKemParameterSet.find(name);
        assertTrue(name, s != null);
        return s;
    }

    /**
     * 주어진 종류의 줄 수를 센다.
     *
     * @param kind 종류
     * @return 줄 수
     */
    private static int count(String kind) {
        int n = 0;
        for (int i = 0; i < LINES.size(); i++) {
            if (LINES.get(i)[0].equals(kind)) {
                n++;
            }
        }
        return n;
    }

    /**
     * 시드(d, z)에서 만든 키 쌍이 ACVP 의 ek, dk 와 같은지 확인한다.
     */
    @Test
    public void keyGen() {
        int checked = 0;
        for (int i = 0; i < LINES.size(); i++) {
            String[] v = LINES.get(i);
            if (!v[0].equals("KEYGEN")) {
                continue;
            }
            byte[][] pair = MlKem.generateKeyPairFromSeed(set(v[1]), Bytes.concat(Hex.decode(v[2]), Hex.decode(v[3])));
            assertEquals(v[1] + " ek", v[4], Hex.encode(pair[0]));
            assertEquals(v[1] + " dk", v[5], Hex.encode(pair[1]));
            checked++;
        }
        assertEquals(count("KEYGEN"), checked);
        assertTrue(checked >= 18);
    }

    /**
     * 주어진 {@code m} 으로 한 캡슐화가 ACVP 의 암호문과 공유 비밀과 같은지 확인한다.
     */
    @Test
    public void encapsulation() {
        int checked = 0;
        for (int i = 0; i < LINES.size(); i++) {
            String[] v = LINES.get(i);
            if (!v[0].equals("ENCAP")) {
                continue;
            }
            byte[][] result = MlKem.encapsulateInternal(set(v[1]), Hex.decode(v[2]), Hex.decode(v[3]));
            assertEquals(v[1] + " c", v[4], Hex.encode(result[1]));
            assertEquals(v[1] + " k", v[5], Hex.encode(result[0]));
            checked++;
        }
        assertTrue(checked >= 18);
    }

    /**
     * 역캡슐화가 ACVP 의 공유 비밀과 같은지 확인한다. 변조된 암호문에서는 규격의 암묵적 거부 값이 나와야 한다.
     */
    @Test
    public void decapsulation() {
        int valid = 0;
        int rejected = 0;
        for (int i = 0; i < LINES.size(); i++) {
            String[] v = LINES.get(i);
            if (!v[0].equals("DECAP")) {
                continue;
            }
            byte[] k = MlKem.decapsulate(set(v[1]), Hex.decode(v[3]), Hex.decode(v[4]));
            assertEquals(v[1] + " 통과여부 " + v[2], v[5], Hex.encode(k));
            if (v[2].equals("1")) {
                valid++;
            } else {
                rejected++;
            }
        }
        assertEquals(15, valid);
        assertEquals(15, rejected);
    }

    /**
     * 캡슐화 키 검사(길이와 모듈러 검사)가 ACVP 의 통과 여부와 같은지 확인한다.
     */
    @Test
    public void encapsulationKeyCheck() {
        int checked = 0;
        for (int i = 0; i < LINES.size(); i++) {
            String[] v = LINES.get(i);
            if (!v[0].equals("EKCHECK")) {
                continue;
            }
            boolean expected = v[2].equals("1");
            assertEquals(v[1] + " " + i, expected, MlKem.isValidEncapsulationKey(set(v[1]), Hex.decode(v[3])));
            checked++;
        }
        assertEquals(count("EKCHECK"), checked);
    }

    /**
     * 역캡슐화 키 검사(길이와 해시 검사)가 ACVP 의 통과 여부와 같은지 확인한다.
     */
    @Test
    public void decapsulationKeyCheck() {
        int checked = 0;
        for (int i = 0; i < LINES.size(); i++) {
            String[] v = LINES.get(i);
            if (!v[0].equals("DKCHECK")) {
                continue;
            }
            boolean expected = v[2].equals("1");
            assertEquals(v[1] + " " + i, expected, MlKem.isValidDecapsulationKey(set(v[1]), Hex.decode(v[3])));
            checked++;
        }
        assertEquals(count("DKCHECK"), checked);
        byte[] dummy = new byte[0];
        assertArrayEquals(dummy, new byte[0]);
    }
}
