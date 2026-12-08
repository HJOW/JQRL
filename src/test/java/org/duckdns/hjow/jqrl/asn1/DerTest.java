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
package org.duckdns.hjow.jqrl.asn1;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.fail;

import java.math.BigInteger;

import org.duckdns.hjow.jqrl.util.Hex;
import org.junit.Test;

/**
 * {@link Der} 와 {@link Oid} 가 만드는 DER 인코딩을 알려진 값과 비교해 검증하는 테스트이다.
 */
public class DerTest {

    /**
     * JUnit 이 테스트 인스턴스를 만들 때 사용하는 기본 생성자이다. 직접 호출하지 않는다.
     */
    public DerTest() {
    }

    /**
     * 길이 필드가 짧은 형식과 긴 형식의 경계에서 올바른지 확인한다.
     */
    @Test
    public void lengthEncoding() {
        assertEquals("00", Hex.encode(Der.encodeLength(0)));
        assertEquals("7f", Hex.encode(Der.encodeLength(127)));
        assertEquals("8180", Hex.encode(Der.encodeLength(128)));
        assertEquals("81ff", Hex.encode(Der.encodeLength(255)));
        assertEquals("820100", Hex.encode(Der.encodeLength(256)));
        assertEquals("82ffff", Hex.encode(Der.encodeLength(65535)));
        assertEquals("83010000", Hex.encode(Der.encodeLength(65536)));
        assertEquals("8401000000", Hex.encode(Der.encodeLength(16777216)));
        assertEquals("847fffffff", Hex.encode(Der.encodeLength(Integer.MAX_VALUE)));
        try {
            Der.encodeLength(-1);
            fail("음수 길이는 거부해야 한다");
        } catch (IllegalArgumentException expected) {
            // 정상
        }
    }

    /**
     * INTEGER 가 2의 보수 최소 길이로 인코딩되는지 확인한다.
     */
    @Test
    public void integerEncoding() {
        assertEquals("020100", Hex.encode(Der.integer(0)));
        assertEquals("02017f", Hex.encode(Der.integer(127)));
        assertEquals("02020080", Hex.encode(Der.integer(128)));
        assertEquals("02020100", Hex.encode(Der.integer(256)));
        assertEquals("020180", Hex.encode(Der.integer(-128)));
        assertEquals("0202ff7f", Hex.encode(Der.integer(-129)));
        assertEquals("0201ff", Hex.encode(Der.integer(-1)));
        assertEquals("02050100000000", Hex.encode(Der.integer(new BigInteger("4294967296"))));
    }

    /**
     * OCTET STRING, BIT STRING, NULL, SEQUENCE, 문맥 태그의 인코딩을 확인한다.
     */
    @Test
    public void simpleTypesEncoding() {
        assertEquals("0403010203", Hex.encode(Der.octetString(new byte[] {1, 2, 3})));
        assertEquals("0400", Hex.encode(Der.octetString(new byte[0])));
        assertEquals("03050001020304", Hex.encode(Der.bitString(new byte[] {1, 2, 3, 4})));
        assertEquals("030100", Hex.encode(Der.bitString(new byte[0])));
        assertEquals("0500", Hex.encode(Der.nullValue()));
        assertEquals("3000", Hex.encode(Der.sequence()));
        assertEquals("30080201010403000000", Hex.encode(Der.sequence(Der.integer(1), Der.octetString(new byte[3]))));
        assertEquals("a003020101", Hex.encode(Der.contextSpecific(0, true, Der.integer(1))));
        assertEquals("8102abcd", Hex.encode(Der.contextSpecific(1, false, new byte[] {(byte) 0xAB, (byte) 0xCD})));
    }

    /**
     * 긴 내용이 긴 길이 형식으로 인코딩되는지 확인한다.
     */
    @Test
    public void largeContentUsesLongLength() {
        byte[] content = new byte[300];
        byte[] encoded = Der.octetString(content);
        assertEquals(4 + 300, encoded.length);
        assertEquals(0x04, encoded[0]);
        assertEquals((byte) 0x82, encoded[1]);
        assertEquals(0x01, encoded[2]);
        assertEquals(0x2C, encoded[3]);
    }

    /**
     * 잘못된 태그와 태그 번호를 거부하는지 확인한다.
     */
    @Test
    public void rejectsBadTags() {
        int[] bad = {-1, 256, 0x1F, 0x3F, 0x5F, 0xFF};
        for (int i = 0; i < bad.length; i++) {
            try {
                Der.encode(bad[i], new byte[0]);
                fail("거부해야 한다 : " + bad[i]);
            } catch (IllegalArgumentException expected) {
                // 정상
            }
        }
        try {
            Der.contextSpecific(31, true, new byte[0]);
            fail("태그 번호 31 은 거부해야 한다");
        } catch (IllegalArgumentException expected) {
            // 정상
        }
    }

    /**
     * 실제 알고리즘 OID 의 인코딩이 알려진 값과 같은지 확인한다.
     */
    @Test
    public void knownOidEncodings() {
        // rsaEncryption
        assertEquals("06092a864886f70d010101", Hex.encode(Der.objectIdentifier("1.2.840.113549.1.1.1")));
        // ML-KEM-768 (첫 하위 식별자 2*40+16 = 0x60)
        assertEquals("0609608648016503040402", Hex.encode(Der.objectIdentifier("2.16.840.1.101.3.4.4.2")));
        // ML-DSA-65
        assertEquals("0609608648016503040312", Hex.encode(Der.objectIdentifier("2.16.840.1.101.3.4.3.18")));
        // id-ecPublicKey
        assertEquals("06072a8648ce3d0201", Hex.encode(Der.objectIdentifier("1.2.840.10045.2.1")));
        // 아크 두 개만 있는 가장 짧은 OID
        assertEquals("060100", Hex.encode(Der.objectIdentifier("0.0")));
        assertEquals("06012a", Hex.encode(Der.objectIdentifier("1.2")));
    }

    /**
     * 여러 OID 가 인코딩과 디코딩을 거쳐 원래대로 돌아오는지 확인한다. 큰 아크 값을 포함한다.
     *
     * @throws Exception 디코딩에 실패한 경우
     */
    @Test
    public void oidRoundTrip() throws Exception {
        String[] oids = {
            "0.0", "0.39", "1.0", "1.39", "2.0", "2.16.840.1.101.3.4.4.1", "2.999.3", "1.3.6.1.4.1.311.21.7",
            "2.25.329800735698586629295641978511506172918", "1.2.127.128.16383.16384.2097151.2097152"
        };
        for (int i = 0; i < oids.length; i++) {
            byte[] contents = Oid.encodeContents(oids[i]);
            assertEquals(oids[i], Oid.decodeContents(contents));
        }
    }

    /**
     * 형식이 잘못된 OID 문자열을 거부하는지 확인한다.
     */
    @Test
    public void rejectsBadOidStrings() {
        String[] bad = {
            "", "1", "1.", ".1", "1..2", "3.1", "0.40", "1.40", "1.2.-3", "1.2.a", "01.2", "1.02", "1.2.3 ", " 1.2",
            "1.2.٣"
        };
        for (int i = 0; i < bad.length; i++) {
            try {
                Oid.encodeContents(bad[i]);
                fail("거부해야 한다 : [" + bad[i] + "]");
            } catch (IllegalArgumentException expected) {
                // 정상
            }
        }
    }

    /**
     * 잘못된 OID 내용 바이트를 거부하는지 확인한다.
     */
    @Test
    public void rejectsBadOidContents() {
        String[] bad = {
            "",          // 비어 있음
            "80",        // 마지막 아크가 중간에 끝남
            "2a86",      // 마지막 아크가 중간에 끝남 (0x86 뒤에 이어질 바이트가 없음)
            "2a8001",    // 아크가 최소 길이가 아님 (앞에 0x80)
            "808001"     // 첫 아크가 최소 길이가 아님
        };
        for (int i = 0; i < bad.length; i++) {
            try {
                Oid.decodeContents(Hex.decode(bad[i]));
                fail("거부해야 한다 : " + bad[i]);
            } catch (Asn1Exception expected) {
                // 정상
            }
        }
    }

    /**
     * 만든 요소를 {@link DerReader} 로 다시 읽으면 값이 같은지 확인한다.
     *
     * @throws Exception 해석에 실패한 경우
     */
    @Test
    public void builtElementsAreReadBack() throws Exception {
        byte[] octets = new byte[70000];
        for (int i = 0; i < octets.length; i++) {
            octets[i] = (byte) i;
        }
        byte[] der = Der.sequence(Der.integer(-123456789), Der.octetString(octets), Der.bitString(octets),
                Der.objectIdentifier("2.16.840.1.101.3.4.3.18"), Der.nullValue());
        DerReader seq = new DerReader(der).read(Der.TAG_SEQUENCE).asSequence();
        assertEquals(BigInteger.valueOf(-123456789), seq.read(Der.TAG_INTEGER).asInteger());
        assertArrayEquals(octets, seq.read(Der.TAG_OCTET_STRING).asOctetString());
        assertArrayEquals(octets, seq.read(Der.TAG_BIT_STRING).asBitString());
        assertEquals("2.16.840.1.101.3.4.3.18", seq.read(Der.TAG_OBJECT_IDENTIFIER).asObjectIdentifier());
        seq.read(Der.TAG_NULL).asNull();
        seq.requireEnd();
    }
}
