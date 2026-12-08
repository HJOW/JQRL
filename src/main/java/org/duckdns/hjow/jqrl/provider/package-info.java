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

/**
 * 자바 암호 구조(JCA)에 JQRL 알고리즘을 등록하는 Provider 패키지이다.
 * <p>
 * {@link org.duckdns.hjow.jqrl.provider.JqrlProvider} 를 등록하면
 * {@code MessageDigest.getInstance("SHA3-256", "JQRL")} 처럼 자바 표준 API 로 JQRL 의 알고리즘을 쓸 수 있다.
 * 알고리즘은 단계별로 추가되며, 현재 등록된 알고리즘이 없는 골격 상태이다.
 * </p>
 */
package org.duckdns.hjow.jqrl.provider;
