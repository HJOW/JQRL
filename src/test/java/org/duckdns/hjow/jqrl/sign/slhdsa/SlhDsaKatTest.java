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

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.Charset;
import java.util.ArrayList;
import java.util.List;

import org.duckdns.hjow.jqrl.util.Hex;
import org.junit.BeforeClass;
import org.junit.Test;

/**
 * NIST ACVP 의 SLH-DSA 시험 벡터(FIPS 205)로 {@link SlhDsa} 를 검증하는 테스트이다.
 * 벡터 파일은 {@code src/test/resources/slhdsa/acvp-slhdsa.txt} 이며 출처는 그 파일의 머리말에 있다.
 * <p>
 * 작은 서명(s) 파라미터 셋은 키 생성과 서명 생성에 해시를 수십만에서 수백만 번 계산하여 느리다. 그래서 이 두 시험은 기본 실행에서
 * 빠른 서명(f) 셋만 확인하고, {@code -Djqrl.slow=true} 를 주면 모든 셋을 확인한다. 검증(verify)은 모든 셋에서 항상 확인한다.
 * </p>
 */
public class SlhDsaKatTest {

    /**
     * 느린 파라미터 셋(s)까지 시험할지 여부이다. {@code -Djqrl.slow=true} 로 켠다.
     */
    private static final boolean SLOW = Boolean.getBoolean("jqrl.slow");

    /**
     * 읽어 들인 벡터 줄이다. ({@code #} 로 시작하는 주석과 빈 줄은 뺀다.)
     */
    private static final List<String[]> LINES = new ArrayList<String[]>();

    /**
     * JUnit 이 테스트 인스턴스를 만들 때 사용하는 기본 생성자이다. 직접 호출하지 않는다.
     */
    public SlhDsaKatTest() {
    }

    /**
     * 벡터 파일을 한 번만 읽는다.
     *
     * @throws Exception 파일을 읽지 못한 경우
     */
    @BeforeClass
    public static void load() throws Exception {
        InputStream in = SlhDsaKatTest.class.getResourceAsStream("/slhdsa/acvp-slhdsa.txt");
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
    private static SlhDsaParameterSet set(String name) {
        SlhDsaParameterSet s = SlhDsaParameterSet.find(name);
        assertTrue(name, s != null);
        return s;
    }

    /**
     * 느린 파라미터 셋(s)이라서 건너뛸지 판단한다.
     *
     * @param name 파라미터 셋 이름
     * @return 건너뛰어야 하면 {@code true}
     */
    private static boolean skip(String name) {
        return !SLOW && name.endsWith("s");
    }

    /**
     * 벡터의 16진수 필드를 바이트로 바꾼다. {@code -} 는 빈 배열이다.
     *
     * @param field 필드
     * @return 바이트 배열
     */
    private static byte[] bytes(String field) {
        return "-".equals(field) ? new byte[0] : Hex.decode(field);
    }

    /**
     * 세 시드에서 만든 키 쌍이 ACVP 의 공개키, 개인키와 같은지 확인한다.
     */
    @Test
    public void keyGen() {
        int checked = 0;
        for (int i = 0; i < LINES.size(); i++) {
            String[] v = LINES.get(i);
            if (!v[0].equals("KEYGEN") || skip(v[1])) {
                continue;
            }
            byte[][] pair = SlhDsa.generateKeyPairFromSeeds(set(v[1]), Hex.decode(v[2]), Hex.decode(v[3]), Hex.decode(v[4]));
            assertEquals(v[1] + " pk", v[5], Hex.encode(pair[0]));
            assertEquals(v[1] + " sk", v[6], Hex.encode(pair[1]));
            checked++;
        }
        assertTrue("검사한 사례 수 : " + checked, checked >= 12);
    }

    /**
     * 서명을 만들어 ACVP 의 서명과 같은지 확인한다. (결정적과 hedged, 순수, 사전 해시, 내부 인터페이스)
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void signature() throws Exception {
        int checked = 0;
        for (int i = 0; i < LINES.size(); i++) {
            String[] v = LINES.get(i);
            if (!v[0].equals("SIGGEN") || skip(v[1])) {
                continue;
            }
            SlhDsaParameterSet set = set(v[1]);
            String iface = v[2];
            boolean deterministic = v[4].equals("1");
            byte[] context = bytes(v[6]);
            byte[] message = bytes(v[7]);
            byte[] addrnd = deterministic ? null : bytes(v[8]);
            byte[] sk = bytes(v[9]);
            byte[] mPrime;
            if (iface.equals("internal")) {
                mPrime = message;
            } else if (v[3].equals("preHash")) {
                mPrime = SlhDsa.formatPreHash(context, v[5], message);
            } else {
                mPrime = org.duckdns.hjow.jqrl.sign.PreHash.formatPure(context, message);
            }
            byte[] actual = SlhDsa.signInternal(set, sk, mPrime, addrnd);
            assertEquals(v[1] + " " + iface + " " + v[3] + " 결정적=" + deterministic + " #" + i, v[10], Hex.encode(actual));
            checked++;
        }
        assertTrue("검사한 사례 수 : " + checked, checked >= 8);
    }

    /**
     * 검증 결과가 ACVP 의 통과 여부와 같은지 확인한다. 모든 파라미터 셋을 항상 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void verification() throws Exception {
        int valid = 0;
        int invalid = 0;
        for (int i = 0; i < LINES.size(); i++) {
            String[] v = LINES.get(i);
            if (!v[0].equals("SIGVER")) {
                continue;
            }
            SlhDsaParameterSet set = set(v[1]);
            String iface = v[2];
            byte[] context = bytes(v[6]);
            byte[] message = bytes(v[7]);
            byte[] pk = bytes(v[8]);
            byte[] sig = bytes(v[9]);
            byte[] mPrime;
            if (iface.equals("internal")) {
                mPrime = message;
            } else if (v[3].equals("preHash")) {
                mPrime = SlhDsa.formatPreHash(context, v[5], message);
            } else {
                mPrime = org.duckdns.hjow.jqrl.sign.PreHash.formatPure(context, message);
            }
            boolean actual = SlhDsa.verifyInternal(set, pk, mPrime, sig);
            assertEquals(v[1] + " " + iface + " " + v[3] + " " + v[10] + " #" + i, v[4].equals("1"), actual);
            if (v[4].equals("1")) {
                valid++;
            } else {
                invalid++;
            }
        }
        assertTrue("올바른 서명 사례 : " + valid, valid >= 12);
        assertTrue("잘못된 서명 사례 : " + invalid, invalid >= 4);
    }
}
