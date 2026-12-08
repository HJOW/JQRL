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
package org.duckdns.hjow.jqrl.provider;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.security.Provider;
import java.security.Security;

import org.duckdns.hjow.jqrl.Jqrl;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

/**
 * {@link JqrlProvider} 의 속성과 등록, 등록 해제를 검증하는 테스트이다.
 */
public class JqrlProviderTest {

    /**
     * JUnit 이 테스트 인스턴스를 만들 때 사용하는 기본 생성자이다. 직접 호출하지 않는다.
     */
    public JqrlProviderTest() {
    }

    /**
     * 각 테스트 전에 등록 상태를 깨끗하게 만든다.
     */
    @Before
    public void removeProviderBefore() {
        Security.removeProvider(JqrlProvider.PROVIDER_NAME);
    }

    /**
     * 각 테스트 후에 등록 상태를 되돌려 다른 테스트에 영향을 주지 않게 한다.
     */
    @After
    public void removeProviderAfter() {
        Security.removeProvider(JqrlProvider.PROVIDER_NAME);
    }

    /**
     * 이름, 설명, 버전이 올바른지 확인한다.
     */
    @Test
    public void hasNameInfoAndVersion() {
        JqrlProvider provider = new JqrlProvider();
        assertEquals("JQRL", provider.getName());
        assertEquals("JQRL", JqrlProvider.PROVIDER_NAME);
        assertEquals(Jqrl.NAME, provider.getName());
        assertTrue(provider.getInfo().indexOf("JQRL") >= 0);
        assertTrue(provider.getVersion() >= 0.0);
    }

    /**
     * 버전 문자열에서 주.부 버전 번호를 만드는 규칙을 확인한다.
     */
    @Test
    public void versionNumberUsesMajorAndMinor() {
        assertEquals(0.1, JqrlProvider.versionNumber("0.1.0"), 0.0);
        assertEquals(0.0, JqrlProvider.versionNumber("0.0.1"), 0.0);
        assertEquals(0.0, JqrlProvider.versionNumber("0.0.1-SNAPSHOT"), 0.0);
        assertEquals(1.2, JqrlProvider.versionNumber("1.2"), 0.0);
        assertEquals(1.2, JqrlProvider.versionNumber("1.2.3.4"), 0.0);
        assertEquals(10.0, JqrlProvider.versionNumber("10"), 0.0);
        assertEquals(0.0, JqrlProvider.versionNumber(Jqrl.UNKNOWN_VERSION), 0.0);
        assertEquals(0.0, JqrlProvider.versionNumber(""), 0.0);
    }

    /**
     * 등록하면 표준 조회 API 로 찾을 수 있고, 여러 번 등록해도 같은 객체가 유지되는지 확인한다.
     */
    @Test
    public void installRegistersOnce() {
        assertFalse(JqrlProvider.isInstalled());
        assertNull(Security.getProvider("JQRL"));
        Provider first = JqrlProvider.install();
        assertNotNull(first);
        assertTrue(first instanceof JqrlProvider);
        assertTrue(JqrlProvider.isInstalled());
        assertSame(first, Security.getProvider("JQRL"));
        assertSame(first, JqrlProvider.install());
        int count = 0;
        Provider[] all = Security.getProviders();
        for (int i = 0; i < all.length; i++) {
            if ("JQRL".equals(all[i].getName())) {
                count++;
            }
        }
        assertEquals(1, count);
    }

    /**
     * 등록을 해제하면 조회되지 않고, 등록되지 않은 상태에서 해제해도 오류가 없는지 확인한다.
     */
    @Test
    public void uninstallRemovesProvider() {
        JqrlProvider.uninstall();
        JqrlProvider.install();
        JqrlProvider.uninstall();
        assertFalse(JqrlProvider.isInstalled());
        assertNull(Security.getProvider("JQRL"));
        JqrlProvider.uninstall();
    }

    /**
     * 같은 이름으로 다른 Provider 가 이미 등록되어 있으면 등록을 거부하고, 그 Provider 를 건드리지 않는지 확인한다.
     */
    @Test
    public void installRefusesNameConflict() {
        Provider imposter = new Provider("JQRL", 1.0, "다른 Provider") {
            private static final long serialVersionUID = 1L;
        };
        Security.addProvider(imposter);
        try {
            JqrlProvider.install();
            fail("이름이 충돌하면 거부해야 한다");
        } catch (IllegalStateException expected) {
            // 정상
        }
        assertFalse(JqrlProvider.isInstalled());
        JqrlProvider.uninstall();
        assertSame(imposter, Security.getProvider("JQRL"));
    }
}
