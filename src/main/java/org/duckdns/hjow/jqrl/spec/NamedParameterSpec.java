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
 * 이름으로 파라미터 셋을 지정하는 명세이다. 자바 11 이상의 {@code java.security.spec.NamedParameterSpec} 과 같은 용도이며,
 * 자바 6 에서도 쓸 수 있다. JQRL 의 {@code KeyPairGenerator} 는 이 클래스와 JDK 의 {@code NamedParameterSpec} 을 모두 받는다.
 * <pre>
 * KeyPairGenerator gen = KeyPairGenerator.getInstance("ML-KEM", "JQRL");
 * gen.initialize(new NamedParameterSpec("ML-KEM-1024"));
 * </pre>
 */
public final class NamedParameterSpec implements AlgorithmParameterSpec {

    /**
     * 파라미터 셋 이름이다.
     */
    private final String name;

    /**
     * 명세를 만든다.
     *
     * @param name 파라미터 셋 이름 (예 : {@code "ML-KEM-768"})
     * @throws IllegalArgumentException 이름이 {@code null} 이거나 비어 있는 경우
     */
    public NamedParameterSpec(String name) {
        if (name == null || name.length() == 0) {
            throw new IllegalArgumentException("이름이 비어 있다.");
        }
        this.name = name;
    }

    /**
     * 파라미터 셋 이름을 알려 준다.
     *
     * @return 이름
     */
    public String getName() {
        return name;
    }
}
