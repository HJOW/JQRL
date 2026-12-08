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
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.math.BigInteger;

import org.duckdns.hjow.jqrl.util.Hex;
import org.junit.Test;

/**
 * {@link DerReader} 와 {@link DerValue} 가 DER 규칙을 엄격히 확인하는지 검증하는 테스트이다.
 */
public class DerReaderTest {

    /**
     * JUnit 이 테스트 인스턴스를 만들 때 사용하는 기본 생성자이다. 직접 호출하지 않는다.
     */
    public DerReaderTest() {
    }

    /**
     * 요소를 차례로 읽고 {@code hasMore}, {@code peekTag}, {@code requireEnd} 가 동작하는지 확인한다.
     *
     * @throws Exception 해석에 실패한 경우
     */
    @Test
    public void readsSequentially() throws Exception {
        DerReader reader = new DerReader(Hex.decode("020105" + "0403aabbcc" + "0500"));
        assertTrue(reader.hasMore());
        assertEquals(0x02, reader.peekTag());
        assertEquals(BigInteger.valueOf(5), reader.read().asInteger());
        assertEquals(0x04, reader.peekTag());
        assertArrayEquals(Hex.decode("aabbcc"), reader.read(Der.TAG_OCTET_STRING).asOctetString());
        reader.read().asNull();
        assertFalse(reader.hasMore());
        reader.requireEnd();
        try {
            reader.read();
            fail("읽을 데이터가 없으면 거부해야 한다");
        } catch (Asn1Exception expected) {
            // 정상
        }
    }

    /**
     * 배열의 일부 구간만 읽을 수 있는지 확인한다.
     *
     * @throws Exception 해석에 실패한 경우
     */
    @Test
    public void readsSubRange() throws Exception {
        byte[] data = Hex.decode("ff" + "020107" + "ff");
        DerReader reader = new DerReader(data, 1, 3);
        assertEquals(BigInteger.valueOf(7), reader.read().asInteger());
        reader.requireEnd();
    }

    /**
     * 데이터가 잘리거나 길이가 맞지 않는 입력을 거부하는지 확인한다.
     */
    @Test
    public void rejectsTruncatedInput() {
        String[] bad = {
            "",                    // 아무것도 없음
            "02",                  // 길이 없음
            "0201",                // 내용 없음
            "04050102",            // 내용이 선언보다 짧음
            "048201",              // 긴 길이 필드가 잘림
            "30030201"             // 바깥 요소의 내용이 선언보다 짧음
        };
        for (int i = 0; i < bad.length; i++) {
            try {
                new DerReader(Hex.decode(bad[i])).read();
                fail("거부해야 한다 : " + bad[i]);
            } catch (Asn1Exception expected) {
                // 정상
            }
        }
    }

    /**
     * DER 에서 허용하지 않는 길이 표기를 거부하는지 확인한다.
     */
    @Test
    public void rejectsNonDerLengths() {
        String[] bad = {
            "0480",                // 정해지지 않은 길이
            "04810101",            // 1 을 긴 형식(81 01)으로 표기
            "04817f00",            // 127 을 긴 형식(81 7f)으로 표기
            "048200ff00",          // 길이 앞에 불필요한 0
            "0485010000000000",    // 길이 필드가 4바이트를 초과
            "0484ffffffff",        // 부호 있는 int 로는 음수가 되는 길이
            "04847fffffff"         // 데이터보다 훨씬 큰 길이
        };
        for (int i = 0; i < bad.length; i++) {
            try {
                new DerReader(Hex.decode(bad[i])).read();
                fail("거부해야 한다 : " + bad[i]);
            } catch (Asn1Exception expected) {
                // 정상
            }
        }
    }

    /**
     * 상위 태그 형식과 태그 불일치를 거부하는지 확인한다.
     *
     * @throws Exception 해석에 실패한 경우
     */
    @Test
    public void rejectsHighTagAndWrongTag() throws Exception {
        try {
            new DerReader(Hex.decode("1f0100")).read();
            fail("상위 태그는 거부해야 한다");
        } catch (Asn1Exception expected) {
            // 정상
        }
        try {
            new DerReader(Hex.decode("020100")).read(Der.TAG_OCTET_STRING);
            fail("태그가 다르면 거부해야 한다");
        } catch (Asn1Exception expected) {
            // 정상
        }
        DerValue v = new DerReader(Hex.decode("020100")).read();
        try {
            v.asOctetString();
            fail("타입이 다르면 거부해야 한다");
        } catch (Asn1Exception expected) {
            // 정상
        }
    }

    /**
     * 뒤에 남은 데이터를 {@code requireEnd} 가 잡아내는지 확인한다.
     *
     * @throws Exception 해석에 실패한 경우
     */
    @Test
    public void requireEndDetectsTrailingData() throws Exception {
        DerReader reader = new DerReader(Hex.decode("020100" + "00"));
        reader.read();
        try {
            reader.requireEnd();
            fail("남은 데이터를 거부해야 한다");
        } catch (Asn1Exception expected) {
            // 정상
        }
    }

    /**
     * INTEGER 의 최소 길이 위반과 빈 내용을 거부하는지 확인한다.
     *
     * @throws Exception 해석에 실패한 경우
     */
    @Test
    public void integerMustBeMinimal() throws Exception {
        assertEquals(BigInteger.valueOf(128), new DerReader(Hex.decode("02020080")).read().asInteger());
        assertEquals(BigInteger.valueOf(-128), new DerReader(Hex.decode("020180")).read().asInteger());
        assertEquals(BigInteger.valueOf(-129), new DerReader(Hex.decode("0202ff7f")).read().asInteger());
        String[] bad = {"0200", "02020001", "0202007f", "0202ff80", "0203000001"};
        for (int i = 0; i < bad.length; i++) {
            try {
                new DerReader(Hex.decode(bad[i])).read().asInteger();
                fail("거부해야 한다 : " + bad[i]);
            } catch (Asn1Exception expected) {
                // 정상
            }
        }
    }

    /**
     * BIT STRING 의 사용하지 않는 비트와 빈 내용, NULL 의 비어 있지 않은 내용을 거부하는지 확인한다.
     *
     * @throws Exception 해석에 실패한 경우
     */
    @Test
    public void bitStringAndNullAreChecked() throws Exception {
        assertArrayEquals(Hex.decode("abcd"), new DerReader(Hex.decode("030300abcd")).read().asBitString());
        assertEquals(0, new DerReader(Hex.decode("030100")).read().asBitString().length);
        String[] badBits = {"0300", "030307abcd", "030101"};
        for (int i = 0; i < badBits.length; i++) {
            try {
                new DerReader(Hex.decode(badBits[i])).read().asBitString();
                fail("거부해야 한다 : " + badBits[i]);
            } catch (Asn1Exception expected) {
                // 정상
            }
        }
        try {
            new DerReader(Hex.decode("050100")).read().asNull();
            fail("비어 있지 않은 NULL 은 거부해야 한다");
        } catch (Asn1Exception expected) {
            // 정상
        }
    }

    /**
     * 구성형이 아닌 요소의 {@code getReader} 호출과 SEQUENCE 가 아닌 요소의 {@code asSequence} 호출을 거부하는지 확인한다.
     *
     * @throws Exception 해석에 실패한 경우
     */
    @Test
    public void readerRequiresConstructedElements() throws Exception {
        DerValue primitive = new DerReader(Hex.decode("020100")).read();
        try {
            primitive.getReader();
            fail("구성형이 아니면 거부해야 한다");
        } catch (Asn1Exception expected) {
            // 정상
        }
        DerValue context = new DerReader(Hex.decode("a003020105")).read();
        assertEquals(BigInteger.valueOf(5), context.getReader().read().asInteger());
        try {
            context.asSequence();
            fail("SEQUENCE 가 아니면 거부해야 한다");
        } catch (Asn1Exception expected) {
            // 정상
        }
    }

    /**
     * {@link DerValue} 가 내용을 복사해 보관하고 인코딩을 되돌려 주는지 확인한다.
     *
     * @throws Exception 해석에 실패한 경우
     */
    @Test
    public void derValueIsDefensive() throws Exception {
        byte[] contents = {1, 2, 3};
        DerValue v = new DerValue(Der.TAG_OCTET_STRING, contents);
        contents[0] = 9;
        assertEquals(1, v.getContents()[0]);
        v.getContents()[1] = 9;
        assertEquals(2, v.getContents()[1]);
        assertEquals(Der.TAG_OCTET_STRING, v.getTag());
        assertEquals("0403010203", Hex.encode(v.encode()));
    }
}
