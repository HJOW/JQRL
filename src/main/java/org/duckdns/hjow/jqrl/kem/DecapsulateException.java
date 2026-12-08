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

import java.security.GeneralSecurityException;

/**
 * 역캡슐화에 실패했을 때 발생하는 예외이다. 암호문의 길이가 맞지 않는 것처럼 암호문의 형식 자체가 잘못된 경우에 발생한다.
 * <p>
 * ML-KEM 은 형식이 맞는 암호문이 변조된 경우에는 예외 대신 가짜 비밀을 돌려준다. (암묵적 거부)
 * 그러므로 이 예외가 나지 않았다고 해서 암호문이 변조되지 않았다는 뜻은 아니다. 이후 단계의 인증(AEAD 태그 등)이 그것을 잡는다.
 * </p>
 */
public class DecapsulateException extends GeneralSecurityException {

    /**
     * 직렬화 버전 번호이다.
     */
    private static final long serialVersionUID = 1L;

    /**
     * 메시지를 지정해 예외를 만든다.
     *
     * @param message 설명
     */
    public DecapsulateException(String message) {
        super(message);
    }
}
