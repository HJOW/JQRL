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
package org.duckdns.hjow.jqrl;

import static org.junit.Assert.assertEquals;
import static org.junit.Assume.assumeTrue;

import org.junit.Test;

/**
 * 테스트가 의도한 JDK 에서 실행되고 있는지 검증하는 테스트이다.
 * <p>
 * pom.xml 의 Surefire 설정은 시스템 속성 {@value #EXPECTED_SPEC_PROPERTY} 에
 * 기대하는 {@code java.specification.version} 값(예 : {@code 1.6}, {@code 1.8}, {@code 25})을 넣는다.
 * 실제 실행 JDK 가 이 값과 다르면 실패하여, 테스트 JDK 설정이 무시되는 상황을 잡아낸다.
 * </p>
 * <p>IDE 에서 직접 실행하는 등 시스템 속성이 없으면 이 테스트는 건너뛴다.</p>
 */
public class RuntimeEnvironmentTest {

    /**
     * 기대하는 자바 사양 버전을 담는 시스템 속성 이름이다. pom.xml 의 Surefire 설정에서 지정한다.
     */
    static final String EXPECTED_SPEC_PROPERTY = "jqrl.test.java.spec";

    /**
     * JUnit 이 테스트 인스턴스를 만들 때 사용하는 기본 생성자이다. 직접 호출하지 않는다.
     */
    public RuntimeEnvironmentTest() {
    }

    /**
     * 실행 중인 JVM 의 {@code java.specification.version} 이 기대값과 같은지 확인한다.
     */
    @Test
    public void runsOnExpectedJdk() {
        String expected = System.getProperty(EXPECTED_SPEC_PROPERTY);
        assumeTrue(expected != null && expected.length() > 0 && expected.indexOf("${") < 0);
        assertEquals("테스트 실행 JDK 가 설정과 다름", expected, System.getProperty("java.specification.version"));
    }
}
