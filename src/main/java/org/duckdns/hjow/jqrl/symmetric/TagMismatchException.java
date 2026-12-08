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
package org.duckdns.hjow.jqrl.symmetric;

import javax.crypto.BadPaddingException;

/**
 * 인증 태그 검증에 실패했을 때 발생하는 예외이다. 암호문이 변조되었거나, 키, nonce, 추가 인증 데이터가 다른 경우이다.
 * <p>
 * {@link BadPaddingException} 을 상속하므로 {@code Cipher} 와 같은 코드에서 같은 방식으로 처리할 수 있다.
 * (자바 7 의 {@code AEADBadTagException} 도 같은 부모를 가진다.)
 * 공격자에게 단서를 주지 않도록 메시지는 실패 원인을 구분하지 않는다.
 * </p>
 */
public class TagMismatchException extends BadPaddingException {

    /**
     * 직렬화 버전 번호이다.
     */
    private static final long serialVersionUID = 1L;

    /**
     * 기본 메시지로 예외를 만든다.
     */
    public TagMismatchException() {
        super("인증 태그가 맞지 않는다.");
    }
}
