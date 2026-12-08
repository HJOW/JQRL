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

import java.io.IOException;

/**
 * DER 또는 PEM 데이터를 해석하다가 형식 오류를 만났을 때 던져지는 예외이다.
 * <p>
 * 입력 데이터가 DER 규칙에 맞지 않거나, 기대한 구조(태그, 길이, 개수)와 다를 때 발생한다.
 * 메시지에는 오류 위치와 원인만 담으며 데이터 내용은 담지 않는다.
 * 키 해석 코드에서는 이 예외를 잡아 {@code InvalidKeySpecException} 등으로 바꿔 던지면 된다.
 * </p>
 * <pre>
 * try {
 *     SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.parse(der);
 * } catch (Asn1Exception e) {
 *     throw new InvalidKeySpecException(e.getMessage());
 * }
 * </pre>
 */
public class Asn1Exception extends IOException {

    /**
     * 직렬화 버전 번호이다.
     */
    private static final long serialVersionUID = 1L;

    /**
     * 오류 설명을 담은 예외를 만든다.
     *
     * @param message 오류 설명 (한국어). 비밀 데이터를 포함하지 않는다.
     */
    public Asn1Exception(String message) {
        super(message);
    }

    /**
     * 오류 설명과 원인 예외를 담은 예외를 만든다.
     *
     * @param message 오류 설명 (한국어). 비밀 데이터를 포함하지 않는다.
     * @param cause 원인 예외
     */
    public Asn1Exception(String message, Throwable cause) {
        super(message, cause);
    }
}
