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
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;

import org.junit.Test;

/**
 * {@link Jqrl} 의 기본 정보 제공 기능을 검증하는 테스트이다.
 * <p>{@code mvn test} 로 실행한다. 빌드 시 버전 리소스가 올바르게 채워졌는지도 함께 확인한다.</p>
 */
public class JqrlTest {

    /**
     * JUnit 이 테스트 인스턴스를 만들 때 사용하는 기본 생성자이다. 직접 호출하지 않는다.
     */
    public JqrlTest() {
    }

    /**
     * 라이브러리 이름이 {@code "JQRL"} 인지 확인한다.
     */
    @Test
    public void nameIsJqrl() {
        assertEquals("JQRL", Jqrl.NAME);
    }

    /**
     * Maven 리소스 필터링으로 버전 문자열이 채워졌는지 확인한다.
     * <p>버전을 읽지 못했거나 {@code ${project.version}} 이 치환되지 않은 채 남아 있으면 실패한다.</p>
     */
    @Test
    public void versionIsFilledByBuild() {
        String version = Jqrl.getVersion();
        assertNotNull(version);
        assertFalse("버전 리소스를 읽지 못함", Jqrl.UNKNOWN_VERSION.equals(version));
        assertFalse("버전이 치환되지 않음 : " + version, version.indexOf("${") >= 0);
    }
}
