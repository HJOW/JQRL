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
package org.duckdns.hjow.jqrl.spec;

import java.security.spec.AlgorithmParameterSpec;

/**
 * 전자서명의 추가 옵션을 지정하는 명세이다. {@code Signature.setParameter(...)} 에 넘긴다. (ML-DSA, SLH-DSA 에서 쓴다.)
 * <ul>
 * <li><b>컨텍스트 문자열</b> : 서명을 쓰임새에 묶는다. 0~255바이트이다. 서명과 검증에서 같은 값을 줘야 한다. 기본은 빈 값이다.</li>
 * <li><b>결정적(deterministic) 서명</b> : 무작위 값 대신 고정값을 써서 같은 입력에 항상 같은 서명이 나오게 한다.
 *     기본은 무작위 값을 섞는 hedged 방식이다. 오류 주입 같은 부채널 공격에는 hedged 방식이 더 안전하다.</li>
 * <li><b>사전 해시(pre-hash)</b> : 메시지를 해시한 값에 서명한다. 해시 이름은 {@code SHA-256}, {@code SHA-512}, {@code SHA3-256},
 *     {@code SHAKE128}, {@code SHAKE256} 등이다. 서명과 검증에서 같은 해시를 줘야 한다.</li>
 * </ul>
 * <pre>
 * Signature sig = Signature.getInstance("ML-DSA-65", "JQRL");
 * sig.initSign(privateKey);
 * sig.setParameter(SignatureParameterSpec.withContext("invoice-v1".getBytes("UTF-8")));
 * sig.update(message);
 * byte[] signature = sig.sign();
 * </pre>
 */
public final class SignatureParameterSpec implements AlgorithmParameterSpec {

    /**
     * 컨텍스트 문자열이다.
     */
    private final byte[] context;

    /**
     * 결정적 서명 여부이다.
     */
    private final boolean deterministic;

    /**
     * 사전 해시 이름이다. {@code null} 이면 순수 방식이다.
     */
    private final String preHash;

    /**
     * 명세를 만든다.
     *
     * @param context 컨텍스트 문자열 (0~255바이트). {@code null} 이면 빈 값이다. 복사해서 보관한다.
     * @param deterministic {@code true} 이면 결정적 서명
     * @param preHash 사전 해시 이름. {@code null} 이면 순수 방식(메시지 전체에 서명)이다.
     * @throws IllegalArgumentException 컨텍스트가 255바이트를 넘는 경우
     */
    public SignatureParameterSpec(byte[] context, boolean deterministic, String preHash) {
        byte[] c = context == null ? new byte[0] : context;
        if (c.length > 255) {
            throw new IllegalArgumentException("컨텍스트 문자열은 255바이트 이하여야 한다 : " + c.length);
        }
        this.context = c.clone();
        this.deterministic = deterministic;
        this.preHash = preHash;
    }

    /**
     * 컨텍스트 문자열만 지정한다. (hedged 방식, 순수 방식)
     *
     * @param context 컨텍스트 문자열 (0~255바이트)
     * @return 명세
     * @throws IllegalArgumentException 컨텍스트가 255바이트를 넘는 경우
     */
    public static SignatureParameterSpec withContext(byte[] context) {
        return new SignatureParameterSpec(context, false, null);
    }

    /**
     * 결정적 서명을 지정한다. (빈 컨텍스트, 순수 방식)
     *
     * @return 명세
     */
    public static SignatureParameterSpec deterministicSignature() {
        return new SignatureParameterSpec(null, true, null);
    }

    /**
     * 사전 해시 방식을 지정한다. (빈 컨텍스트, hedged 방식)
     *
     * @param hashName 해시 이름 (예 : {@code "SHA-512"})
     * @return 명세
     */
    public static SignatureParameterSpec preHashed(String hashName) {
        return new SignatureParameterSpec(null, false, hashName);
    }

    /**
     * 컨텍스트 문자열을 알려 준다.
     *
     * @return 컨텍스트의 복사본 (없으면 길이 0)
     */
    public byte[] getContext() {
        return context.clone();
    }

    /**
     * 결정적 서명인지 알려 준다.
     *
     * @return 결정적 서명이면 {@code true}
     */
    public boolean isDeterministic() {
        return deterministic;
    }

    /**
     * 사전 해시 이름을 알려 준다.
     *
     * @return 해시 이름. 순수 방식이면 {@code null}
     */
    public String getPreHash() {
        return preHash;
    }
}
