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

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotSame;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.junit.Assume.assumeTrue;

import java.security.DigestException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.SecureRandom;
import java.util.Locale;

import org.duckdns.hjow.jqrl.provider.JqrlProvider;
import org.duckdns.hjow.jqrl.util.Hex;
import org.junit.Test;

/**
 * SHA3-224/256/384/512 와 SHAKE 고정 길이 해시({@link KeccakDigest})를 검증하는 테스트이다.
 * 기대값은 파이썬 {@code hashlib} 으로 계산한 값과 FIPS 202 예제 값이다.
 */
public class KeccakDigestTest {

    /**
     * 실험에 쓰는 SHA-3 알고리즘 이름이다.
     */
    private static final String[] NAMES = {"SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512"};

    /**
     * 이름과 같은 순서의 율(바이트)이다.
     */
    private static final int[] RATES = {144, 136, 104, 72};

    /**
     * 빈 메시지의 해시이다.
     */
    private static final String[] EMPTY = {
        "6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7",
        "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
        "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004",
        "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558"
            + "f500199d95b6d3e301758586281dcd26"
    };

    /**
     * 메시지 {@code "abc"} 의 해시이다.
     */
    private static final String[] ABC = {
        "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf",
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
        "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25",
        "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e39340"
            + "57340b4cf408d5a56592f8274eec53f0"
    };

    /**
     * 56바이트 메시지 {@code "abcdbcde...nopq"} 의 해시이다.
     */
    private static final String[] NIST56 = {
        "8a24108b154ada21c9fd5574494479ba5c7e7ab76ef264ead0fcce33",
        "41c0dba2a9d6240849100376a8235e2c82e1b9998a999e21db32dd97496d3376",
        "991c665755eb3a4b6bbdfb75c78a492e8c56a22c5c4d7e429bfdbc32b9d4ad5aa04a1f076e62fea19eef51acd0657c22",
        "04a371e84ecfb5b8b77cb48610fca8182dd457ce6f326a0fd3d7ec2f1e91636dee691fbe0c985302ba1b0d8dc78c0863"
            + "46b533b49c030d99a27daf1139d6e75e"
    };

    /**
     * {@code "a"} 를 100만 번 반복한 메시지의 해시이다.
     */
    private static final String[] MILLION_A = {
        "d69335b93325192e516a912e6d19a15cb51c6ed5c15243e7a7fd653c",
        "5c8875ae474a3634ba4fd55ec85bffd661f32aca75c6d699d0cdcb6c115891c1",
        "eee9e24d78c1855337983451df97c8ad9eedf256c6334f8e948d252d5e0e76847aa0774ddb90a842190d2c558b4b8340",
        "3c3a876da14034ab60627c077bb98f7e120a2a5370212dffb3385a18d4f38859ed311d0a9d5141ce9cc5c66ee689b266"
            + "a8aa18ace8282a0e0db596c90b0a7b87"
    };

    /**
     * 길이가 {@code 율-1, 율, 율+1} 인 패턴 메시지의 해시이다. 율 경계의 패딩을 확인한다.
     */
    private static final String[][] BOUNDARY = {
        {"173f9a33363959f396f98143846cdcf196c4b53b790ab7e87896dbef",
         "9f86e9419fb4b658c051ca35aaa2dca71c64797be6af09cbb466ae5d",
         "a147c15d032f4f45c3b2dbb44e7a886e6826834cfc78d9310d592e19"},
        {"d9dcf1f98e49a79b0643a9e68fef48079ff8777c5e7e7f93469ded65f192ac71",
         "743bd32e775ac7387a57d4d574c89ddef5ebcb08bb5cc6b88c55a27b5035cc45",
         "01d47e8d6dce6e3dcbf1baa6f845b6ace4ef74bd17da8176ecc49bc35dbe5d21"},
        {"278a05f99eb8cce92583ed5cc7f0f1db39e15c6fe7eec3470d8faac66606dd9415eff75920fd39e03e08452c74aa3d76",
         "f89b2364b91de0445508314c65afc20664d0a3e01544d4e13e87d798ec341b07f146a3e71a5c1919e8061f733a8ffe4a",
         "aa637e2b76610e009335ce271afd9348f499e85239d86c220077827ab29d9975a0479d7a0ffa95bded7c3446b5bcd0b0"},
        {"a02d5795bffd44cb0ac3cc3401ae89056b8017242eaf7e802033e974672ce7945811760c3b0d9578bc51bf90c364636a"
            + "c87cda9b4f3e45620ea9c030421e9d86",
         "2ec0da5ff440c192d33033c4257eb39dcbd27edd7e41b5ac8db9daf13db501a2ef938151aaddd82f600335654f77512c"
            + "bcc926ec5abb05b79282ec716d685618",
         "d26d1f9fc91b1d6c31405cc4a546f246fa7777f698d956c26a15170bccdd696aab3ee2e0597ee6f33bc7ac0336b1e4bf"
            + "a0cc4355ab9faf8111cf27312640fd65"}
    };

    /**
     * JUnit 이 테스트 인스턴스를 만들 때 사용하는 기본 생성자이다. 직접 호출하지 않는다.
     */
    public KeccakDigestTest() {
    }

    /**
     * 이름으로 직접 만든 해시 객체를 돌려준다.
     *
     * @param index {@link #NAMES} 의 인덱스
     * @return 새 해시 객체
     */
    private static MessageDigest create(int index) {
        switch (index) {
        case 0:
            return new KeccakDigest.Sha3_224();
        case 1:
            return new KeccakDigest.Sha3_256();
        case 2:
            return new KeccakDigest.Sha3_384();
        default:
            return new KeccakDigest.Sha3_512();
        }
    }

    /**
     * 패턴 바이트 배열을 만든다. {@code i * 7 + 3} 의 하위 8비트이다.
     *
     * @param length 길이
     * @return 패턴 배열
     */
    private static byte[] pattern(int length) {
        byte[] data = new byte[length];
        for (int i = 0; i < length; i++) {
            data[i] = (byte) (i * 7 + 3);
        }
        return data;
    }

    /**
     * ASCII 문자열을 바이트로 바꾼다.
     *
     * @param text ASCII 문자열
     * @return 바이트 배열
     */
    private static byte[] ascii(String text) {
        byte[] out = new byte[text.length()];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) text.charAt(i);
        }
        return out;
    }

    /**
     * 빈 메시지, {@code "abc"}, 56바이트 NIST 메시지의 알려진 해시와 같은지 확인한다.
     */
    @Test
    public void knownAnswers() {
        for (int i = 0; i < NAMES.length; i++) {
            MessageDigest md = create(i);
            assertEquals(NAMES[i], md.getAlgorithm());
            assertEquals(NAMES[i] + " 빈 메시지", EMPTY[i], Hex.encode(md.digest()));
            assertEquals(NAMES[i] + " abc", ABC[i], Hex.encode(md.digest(ascii("abc"))));
            assertEquals(NAMES[i] + " 56바이트", NIST56[i],
                    Hex.encode(md.digest(ascii("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"))));
        }
    }

    /**
     * {@code "a"} 100만 개 입력의 해시가 알려진 값과 같은지 확인한다. 여러 블록을 넘는 흡수를 검증한다.
     */
    @Test
    public void millionA() {
        byte[] chunk = new byte[1000];
        for (int i = 0; i < chunk.length; i++) {
            chunk[i] = 'a';
        }
        for (int i = 0; i < NAMES.length; i++) {
            MessageDigest md = create(i);
            for (int n = 0; n < 1000; n++) {
                md.update(chunk);
            }
            assertEquals(NAMES[i], MILLION_A[i], Hex.encode(md.digest()));
        }
    }

    /**
     * 길이가 율-1, 율, 율+1 인 입력의 해시가 알려진 값과 같은지 확인한다.
     */
    @Test
    public void rateBoundaries() {
        for (int i = 0; i < NAMES.length; i++) {
            for (int k = 0; k < 3; k++) {
                MessageDigest md = create(i);
                int length = RATES[i] - 1 + k;
                assertEquals(NAMES[i] + " 길이 " + length, BOUNDARY[i][k], Hex.encode(md.digest(pattern(length))));
            }
        }
    }

    /**
     * 입력을 어떻게 쪼개 넣어도 한 번에 넣은 것과 같은 결과가 나오는지 확인한다.
     */
    @Test
    public void chunkedUpdatesMatchOneShot() {
        byte[] data = pattern(1000);
        for (int i = 0; i < NAMES.length; i++) {
            byte[] expected = create(i).digest(data);
            for (int step = 1; step <= 150; step += 7) {
                MessageDigest md = create(i);
                int pos = 0;
                while (pos < data.length) {
                    int n = Math.min(step, data.length - pos);
                    md.update(data, pos, n);
                    pos += n;
                }
                assertArrayEquals(NAMES[i] + " 조각 " + step, expected, md.digest());
            }
            MessageDigest byByte = create(i);
            for (int k = 0; k < data.length; k++) {
                byByte.update(data[k]);
            }
            assertArrayEquals(NAMES[i] + " 바이트 단위", expected, byByte.digest());
        }
    }

    /**
     * {@code digest()} 뒤에 객체가 처음 상태로 돌아가고, {@code reset()} 이 입력을 버리는지 확인한다.
     */
    @Test
    public void resetsAfterDigest() {
        MessageDigest md = new KeccakDigest.Sha3_256();
        md.update(pattern(10));
        byte[] first = md.digest();
        assertEquals(Hex.encode(first), Hex.encode(new KeccakDigest.Sha3_256().digest(pattern(10))));
        assertEquals(EMPTY[1], Hex.encode(md.digest()));
        md.update(pattern(500));
        md.reset();
        assertEquals(EMPTY[1], Hex.encode(md.digest()));
    }

    /**
     * 출력 길이와 율이 규격과 같은지 확인한다.
     */
    @Test
    public void digestLengths() {
        int[] lengths = {28, 32, 48, 64};
        for (int i = 0; i < NAMES.length; i++) {
            KeccakDigest md = (KeccakDigest) create(i);
            assertEquals(lengths[i], md.getDigestLength());
            assertEquals(RATES[i], md.getRate());
        }
        assertEquals(32, new KeccakDigest.Shake128().getDigestLength());
        assertEquals(64, new KeccakDigest.Shake256().getDigestLength());
    }

    /**
     * {@code digest(buf, offset, len)} 이 지정한 위치에 쓰고, 공간이 모자라면 예외를 던지는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void digestIntoBuffer() throws Exception {
        MessageDigest md = new KeccakDigest.Sha3_256();
        byte[] buf = new byte[40];
        int n = md.digest(buf, 4, 32);
        assertEquals(32, n);
        assertEquals(EMPTY[1], Hex.encode(buf, 4, 32));
        assertEquals(0, buf[0]);
        assertEquals(0, buf[39]);
        try {
            md.digest(new byte[10], 0, 10);
            fail("공간이 모자라면 DigestException 이 나야 한다.");
        } catch (DigestException expected) {
            assertTrue(true);
        }
    }

    /**
     * {@code clone()} 한 객체가 원본과 독립적으로 이어서 계산되는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void cloneIsIndependent() throws Exception {
        MessageDigest md = new KeccakDigest.Sha3_512();
        md.update(pattern(100));
        MessageDigest copy = (MessageDigest) md.clone();
        assertNotSame(md, copy);
        md.update(pattern(50));
        copy.update(pattern(7));
        assertArrayEquals(new KeccakDigest.Sha3_512().digest(concat(pattern(100), pattern(50))), md.digest());
        assertArrayEquals(new KeccakDigest.Sha3_512().digest(concat(pattern(100), pattern(7))), copy.digest());
    }

    /**
     * 두 배열을 이어 붙인다.
     *
     * @param a 앞 배열
     * @param b 뒤 배열
     * @return 이어 붙인 배열
     */
    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    /**
     * SHAKE 고정 길이 해시가 알려진 값과 같은지 확인한다.
     */
    @Test
    public void shakeFixedLength() {
        assertEquals("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
                Hex.encode(new KeccakDigest.Shake128().digest()));
        assertEquals("5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8",
                Hex.encode(new KeccakDigest.Shake128().digest(ascii("abc"))));
        assertEquals("46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
                + "d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be",
                Hex.encode(new KeccakDigest.Shake256().digest()));
        assertEquals("483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
                + "d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4",
                Hex.encode(new KeccakDigest.Shake256().digest(ascii("abc"))));
    }

    /**
     * Provider 를 통해 이름, 별칭, OID 로 해시를 찾을 수 있는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void providerLookup() throws Exception {
        Provider provider = new JqrlProvider();
        String[] oids = {"2.16.840.1.101.3.4.2.7", "2.16.840.1.101.3.4.2.8", "2.16.840.1.101.3.4.2.9",
            "2.16.840.1.101.3.4.2.10"};
        for (int i = 0; i < NAMES.length; i++) {
            MessageDigest byName = MessageDigest.getInstance(NAMES[i], provider);
            assertSame(provider, byName.getProvider());
            assertEquals(ABC[i], Hex.encode(byName.digest(ascii("abc"))));
            MessageDigest byOid = MessageDigest.getInstance(oids[i], provider);
            assertEquals(ABC[i], Hex.encode(byOid.digest(ascii("abc"))));
            MessageDigest byOidPrefixed = MessageDigest.getInstance("OID." + oids[i], provider);
            assertEquals(ABC[i], Hex.encode(byOidPrefixed.digest(ascii("abc"))));
            MessageDigest lower = MessageDigest.getInstance(NAMES[i].toLowerCase(Locale.ENGLISH), provider);
            assertEquals(ABC[i], Hex.encode(lower.digest(ascii("abc"))));
        }
        assertEquals(32, MessageDigest.getInstance("SHAKE128", provider).getDigestLength());
        assertEquals(64, MessageDigest.getInstance("SHAKE256-512", provider).getDigestLength());
        assertEquals(32, MessageDigest.getInstance("2.16.840.1.101.3.4.2.11", provider).getDigestLength());
        assertEquals(64, MessageDigest.getInstance("2.16.840.1.101.3.4.2.12", provider).getDigestLength());
    }

    /**
     * Provider 가 돌려준 객체를 {@code clone()} 할 수 있는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void providerObjectIsCloneable() throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA3-256", new JqrlProvider());
        md.update(pattern(33));
        MessageDigest copy = (MessageDigest) md.clone();
        assertArrayEquals(md.digest(), copy.digest());
    }

    /**
     * Provider 에 없는 이름은 찾지 못하는지 확인한다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void unknownNameIsRejected() throws Exception {
        try {
            MessageDigest.getInstance("SHA3-999", new JqrlProvider());
            fail("없는 알고리즘은 예외가 나야 한다.");
        } catch (NoSuchAlgorithmException expected) {
            assertFalse(expected.getMessage() == null);
        }
    }

    /**
     * JDK 에 내장된 같은 알고리즘(JDK 9 이상)과 무작위 입력에서 결과가 같은지 비교한다.
     * 내장 구현이 없는 JDK 에서는 건너뛴다.
     *
     * @throws Exception 예기치 못한 오류
     */
    @Test
    public void matchesBuiltInProvider() throws Exception {
        SecureRandom random = new SecureRandom();
        String[] builtIn = {"SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512", "SHAKE128-256", "SHAKE256-512"};
        int compared = 0;
        for (int i = 0; i < builtIn.length; i++) {
            MessageDigest jdk;
            try {
                jdk = MessageDigest.getInstance(builtIn[i]);
            } catch (NoSuchAlgorithmException e) {
                continue;
            }
            MessageDigest mine = MessageDigest.getInstance(builtIn[i], new JqrlProvider());
            assertEquals(jdk.getDigestLength(), mine.getDigestLength());
            for (int n = 0; n < 60; n++) {
                byte[] data = new byte[random.nextInt(700)];
                random.nextBytes(data);
                assertArrayEquals(builtIn[i] + " 길이 " + data.length, jdk.digest(data), mine.digest(data));
            }
            compared++;
        }
        assumeTrue("JDK 에 내장된 SHA-3 가 없어 비교를 건너뛴다.", compared > 0);
    }
}
