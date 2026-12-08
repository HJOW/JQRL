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
package org.duckdns.hjow.jqrl.sign;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Locale;

import org.duckdns.hjow.jqrl.asn1.Der;
import org.duckdns.hjow.jqrl.digest.KeccakDigest;
import org.duckdns.hjow.jqrl.digest.Shake;
import org.duckdns.hjow.jqrl.util.Bytes;

/**
 * 전자서명의 서명 대상 메시지({@code M'}) 형식과 사전 해시(pre-hash)를 다루는 공통 유틸이다.
 * ML-DSA(FIPS 204)와 SLH-DSA(FIPS 205)가 같은 형식을 쓴다.
 * <ul>
 * <li>순수 방식 : {@code M' = 0x00 || len(ctx) || ctx || M}</li>
 * <li>사전 해시 방식 : {@code M' = 0x01 || len(ctx) || ctx || DER(OID(해시)) || PH(M)}</li>
 * </ul>
 * 컨텍스트 문자열 {@code ctx} 는 0~255바이트이다. 사전 해시의 SHAKE128 은 32바이트, SHAKE256 은 64바이트를 쓴다.
 */
public final class PreHash {

    /**
     * 인스턴스를 만들 수 없다. 정적 메소드만 쓴다.
     */
    private PreHash() {
    }

    /**
     * 순수 방식의 서명 대상 {@code M'} 을 만든다.
     *
     * @param context 컨텍스트 문자열 (0~255바이트). {@code null} 이면 빈 값이다.
     * @param message 메시지
     * @return {@code M'}
     * @throws IllegalArgumentException 컨텍스트가 255바이트를 넘는 경우
     */
    public static byte[] formatPure(byte[] context, byte[] message) {
        byte[] ctx = checkContext(context);
        return Bytes.concat(new byte[] {0, (byte) ctx.length}, ctx, message);
    }

    /**
     * 사전 해시 방식의 서명 대상 {@code M'} 을 만든다.
     *
     * @param context 컨텍스트 문자열 (0~255바이트). {@code null} 이면 빈 값이다.
     * @param hashName 해시 이름 ({@link #names()} 참고)
     * @param message 메시지. 이 메소드가 해시한다.
     * @return {@code M'}
     * @throws IllegalArgumentException 컨텍스트가 255바이트를 넘는 경우
     * @throws NoSuchAlgorithmException 지원하지 않는 해시이거나 이 JDK 에 해시가 없는 경우
     */
    public static byte[] formatPreHash(byte[] context, String hashName, byte[] message) throws NoSuchAlgorithmException {
        byte[] ctx = checkContext(context);
        String canonical = canonicalHash(hashName);
        byte[] digest = digest(canonical, message);
        return Bytes.concat(new byte[] {1, (byte) ctx.length}, ctx, Der.objectIdentifier(hashOid(canonical)), digest);
    }

    /**
     * 사전 해시 방식에서 쓸 수 있는 해시 이름 목록이다. SHA-2 계열은 JDK 에 해당 해시가 있어야 쓸 수 있다.
     * (JDK 6 에는 SHA-224 와 SHA-512/t 가 없다.)
     *
     * @return 이름 배열
     */
    public static String[] names() {
        return new String[] {"SHA-224", "SHA-256", "SHA-384", "SHA-512", "SHA-512/224", "SHA-512/256", "SHA3-224",
            "SHA3-256", "SHA3-384", "SHA3-512", "SHAKE128", "SHAKE256"};
    }

    /**
     * 해시 이름을 표준 이름으로 바꾼다.
     *
     * @param name 해시 이름 ({@code SHA-256}, {@code SHA2-256}, {@code SHA3-512}, {@code SHAKE-128} 등. 대소문자와 {@code -}, {@code _} 무시)
     * @return 표준 이름 ({@link #names()} 의 항목)
     * @throws NoSuchAlgorithmException 지원하지 않는 이름인 경우
     */
    public static String canonicalHash(String name) throws NoSuchAlgorithmException {
        if (name == null) {
            throw new NoSuchAlgorithmException("해시 이름이 null 이다.");
        }
        String key = name.toUpperCase(Locale.ENGLISH).replace("-", "").replace("_", "");
        String[][] table = {{"SHA224", "SHA-224"}, {"SHA2224", "SHA-224"}, {"SHA256", "SHA-256"},
            {"SHA2256", "SHA-256"}, {"SHA384", "SHA-384"}, {"SHA2384", "SHA-384"}, {"SHA512", "SHA-512"},
            {"SHA2512", "SHA-512"}, {"SHA512/224", "SHA-512/224"}, {"SHA2512/224", "SHA-512/224"},
            {"SHA512/256", "SHA-512/256"}, {"SHA2512/256", "SHA-512/256"}, {"SHA3224", "SHA3-224"},
            {"SHA3256", "SHA3-256"}, {"SHA3384", "SHA3-384"}, {"SHA3512", "SHA3-512"}, {"SHAKE128", "SHAKE128"},
            {"SHAKE256", "SHAKE256"}};
        for (int i = 0; i < table.length; i++) {
            if (table[i][0].equals(key)) {
                return table[i][1];
            }
        }
        throw new NoSuchAlgorithmException("지원하지 않는 사전 해시이다 : " + name);
    }

    /**
     * 사전 해시의 OID 를 알려 준다. (NIST CSOR 의 해시 알고리즘 OID {@code 2.16.840.1.101.3.4.2.x})
     *
     * @param canonical 표준 해시 이름
     * @return OID 문자열
     * @throws IllegalArgumentException 알 수 없는 해시인 경우
     */
    public static String hashOid(String canonical) {
        String[][] table = {{"SHA-256", "1"}, {"SHA-384", "2"}, {"SHA-512", "3"}, {"SHA-224", "4"}, {"SHA-512/224", "5"},
            {"SHA-512/256", "6"}, {"SHA3-224", "7"}, {"SHA3-256", "8"}, {"SHA3-384", "9"}, {"SHA3-512", "10"},
            {"SHAKE128", "11"}, {"SHAKE256", "12"}};
        for (int i = 0; i < table.length; i++) {
            if (table[i][0].equals(canonical)) {
                return "2.16.840.1.101.3.4.2." + table[i][1];
            }
        }
        throw new IllegalArgumentException("알 수 없는 해시이다 : " + canonical);
    }

    /**
     * 사전 해시를 계산한다. SHAKE128 은 32바이트, SHAKE256 은 64바이트를 쓴다.
     *
     * @param canonical 표준 해시 이름
     * @param message 메시지
     * @return 해시 값
     * @throws NoSuchAlgorithmException 이 JDK 에 해시가 없는 경우
     */
    public static byte[] digest(String canonical, byte[] message) throws NoSuchAlgorithmException {
        if ("SHA3-224".equals(canonical)) {
            return new KeccakDigest.Sha3_224().digest(message);
        }
        if ("SHA3-256".equals(canonical)) {
            return new KeccakDigest.Sha3_256().digest(message);
        }
        if ("SHA3-384".equals(canonical)) {
            return new KeccakDigest.Sha3_384().digest(message);
        }
        if ("SHA3-512".equals(canonical)) {
            return new KeccakDigest.Sha3_512().digest(message);
        }
        if ("SHAKE128".equals(canonical)) {
            return Shake.shake128(message, 32);
        }
        if ("SHAKE256".equals(canonical)) {
            return Shake.shake256(message, 64);
        }
        return MessageDigest.getInstance(canonical).digest(message);
    }

    /**
     * 컨텍스트 문자열을 검사한다.
     *
     * @param context 컨텍스트 ({@code null} 가능)
     * @return {@code null} 이면 빈 배열, 아니면 그대로
     * @throws IllegalArgumentException 255바이트를 넘는 경우
     */
    private static byte[] checkContext(byte[] context) {
        if (context == null) {
            return Bytes.EMPTY;
        }
        if (context.length > 255) {
            throw new IllegalArgumentException("컨텍스트 문자열은 255바이트 이하여야 한다 : " + context.length);
        }
        return context;
    }
}
