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

import org.duckdns.hjow.jqrl.util.Base64Codec;

/**
 * PEM 텍스트 형식과 DER 바이트열 사이의 변환을 제공한다. (RFC 7468)
 * <p>
 * PEM 은 DER 를 Base64 로 바꾸고 {@code -----BEGIN 레이블-----} 과 {@code -----END 레이블-----} 로 감싼 텍스트이다.
 * 공개키의 레이블은 {@link #LABEL_PUBLIC_KEY}, 개인키(PKCS#8)의 레이블은 {@link #LABEL_PRIVATE_KEY} 이다.
 * 한 문자열에 PEM 객체 하나만 담을 수 있다.
 * </p>
 * <p>사용 예 :</p>
 * <pre>
 * String pem = Pem.encode(Pem.LABEL_PUBLIC_KEY, x509Der);
 * byte[] der = Pem.decode(pem, Pem.LABEL_PUBLIC_KEY);   // 레이블이 다르면 예외
 * </pre>
 * <p>
 * 개인키를 PEM 으로 바꾸면 {@code String} 이 만들어진다. 문자열은 지울 수 없으므로 개인키를 오래 보관하는 용도로는
 * DER 바이트 배열을 쓰는 편이 안전하다.
 * </p>
 */
public final class Pem {

    /**
     * 공개키(X.509 SubjectPublicKeyInfo) PEM 의 레이블이다.
     */
    public static final String LABEL_PUBLIC_KEY = "PUBLIC KEY";

    /**
     * 개인키(PKCS#8 PrivateKeyInfo) PEM 의 레이블이다.
     */
    public static final String LABEL_PRIVATE_KEY = "PRIVATE KEY";

    /**
     * 시작 줄의 앞부분이다.
     */
    private static final String BEGIN = "-----BEGIN ";

    /**
     * 끝 줄의 앞부분이다.
     */
    private static final String END = "-----END ";

    /**
     * 경계 줄의 뒷부분이다.
     */
    private static final String DASHES = "-----";

    /**
     * 본문의 한 줄 길이이다. (RFC 7468 의 권장값)
     */
    private static final int LINE_LENGTH = 64;

    /**
     * 인스턴스 생성을 막기 위한 생성자이다. 모든 기능은 정적 메소드로 사용한다.
     */
    private Pem() {
    }

    /**
     * DER 바이트열을 PEM 텍스트로 바꾼다.
     * <p>본문은 64자마다 줄바꿈({@code \n})하며, 마지막 끝 줄 뒤에도 줄바꿈을 붙인다.</p>
     *
     * @param label 레이블. 영문 대문자, 숫자, 공백으로만 이루어져야 한다. (예 : {@code "PUBLIC KEY"})
     * @param der DER 바이트열
     * @return PEM 텍스트
     * @throws NullPointerException 인자가 {@code null} 인 경우
     * @throws IllegalArgumentException 레이블이 비어 있거나 허용하지 않는 문자가 있는 경우
     */
    public static String encode(String label, byte[] der) {
        checkLabel(label);
        StringBuilder sb = new StringBuilder();
        sb.append(BEGIN).append(label).append(DASHES).append('\n');
        if (der.length > 0) {
            sb.append(Base64Codec.encode(der, LINE_LENGTH, "\n")).append('\n');
        }
        sb.append(END).append(label).append(DASHES).append('\n');
        return sb.toString();
    }

    /**
     * PEM 텍스트에서 DER 바이트열을 꺼낸다.
     * <p>줄바꿈은 {@code \n}, {@code \r\n} 모두 받는다. 앞뒤의 공백 줄은 무시한다.</p>
     *
     * @param pem PEM 텍스트
     * @param expectedLabel 기대하는 레이블. {@code null} 이면 레이블을 확인하지 않는다.
     * @return DER 바이트열
     * @throws NullPointerException {@code pem} 이 {@code null} 인 경우
     * @throws Asn1Exception PEM 형식이 아니거나, 시작과 끝 레이블이 다르거나, 기대한 레이블과 다르거나,
     *         본문이 올바른 Base64 가 아니거나, 객체 뒤에 다른 내용이 있는 경우
     */
    public static byte[] decode(String pem, String expectedLabel) throws Asn1Exception {
        String[] parts = split(pem);
        if (expectedLabel != null && !expectedLabel.equals(parts[0])) {
            throw new Asn1Exception("PEM 레이블이 다르다. 기대=" + expectedLabel + ", 실제=" + parts[0]);
        }
        try {
            return Base64Codec.decode(parts[1]);
        } catch (IllegalArgumentException e) {
            throw new Asn1Exception("PEM 본문이 올바른 Base64 가 아니다.", e);
        }
    }

    /**
     * PEM 텍스트의 레이블만 읽는다. 본문은 해석하지 않는다.
     *
     * @param pem PEM 텍스트
     * @return 레이블 (예 : {@code "PRIVATE KEY"})
     * @throws NullPointerException {@code pem} 이 {@code null} 인 경우
     * @throws Asn1Exception PEM 형식이 아닌 경우
     */
    public static String readLabel(String pem) throws Asn1Exception {
        return split(pem)[0];
    }

    /**
     * PEM 텍스트를 레이블과 Base64 본문으로 나눈다.
     *
     * @param pem PEM 텍스트
     * @return 길이 2 인 배열. {@code [0]} 은 레이블, {@code [1]} 은 Base64 본문
     * @throws Asn1Exception 경계 줄이 올바르지 않거나, 레이블이 맞지 않거나, 끝 줄 뒤에 다른 내용이 있는 경우
     */
    private static String[] split(String pem) throws Asn1Exception {
        String text = pem.trim();
        if (!text.startsWith(BEGIN)) {
            throw new Asn1Exception("PEM 시작 줄(" + BEGIN + "...)이 없다.");
        }
        int labelEnd = text.indexOf(DASHES, BEGIN.length());
        if (labelEnd < 0) {
            throw new Asn1Exception("PEM 시작 줄이 올바르지 않다.");
        }
        String label = text.substring(BEGIN.length(), labelEnd);
        if (label.length() == 0) {
            throw new Asn1Exception("PEM 레이블이 비어 있다.");
        }
        String endLine = END + label + DASHES;
        int endPos = text.indexOf(endLine, labelEnd + DASHES.length());
        if (endPos < 0) {
            throw new Asn1Exception("PEM 끝 줄(" + endLine + ")이 없다.");
        }
        if (endPos + endLine.length() != text.length()) {
            throw new Asn1Exception("PEM 끝 줄 뒤에 다른 내용이 있다.");
        }
        String body = text.substring(labelEnd + DASHES.length(), endPos);
        if (body.indexOf(DASHES) >= 0) {
            throw new Asn1Exception("PEM 본문에 경계 줄이 섞여 있다.");
        }
        return new String[] {label, body};
    }

    /**
     * 레이블이 PEM 에 쓸 수 있는 형식인지 검사한다.
     *
     * @param label 검사할 레이블
     * @throws NullPointerException {@code label} 이 {@code null} 인 경우
     * @throws IllegalArgumentException 비어 있거나 영문 대문자, 숫자, 공백 이외의 문자가 있는 경우
     */
    private static void checkLabel(String label) {
        if (label.length() == 0) {
            throw new IllegalArgumentException("PEM 레이블이 비어 있다.");
        }
        for (int i = 0; i < label.length(); i++) {
            char c = label.charAt(i);
            boolean ok = (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == ' ';
            if (!ok) {
                throw new IllegalArgumentException("PEM 레이블에는 영문 대문자, 숫자, 공백만 쓸 수 있다 : " + label);
            }
        }
    }
}
