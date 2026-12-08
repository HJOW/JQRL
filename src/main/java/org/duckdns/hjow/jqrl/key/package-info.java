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
 * JQRL 이 만드는 모든 키 객체의 공통 규약을 담은 패키지이다.
 * <ul>
 * <li>{@link org.duckdns.hjow.jqrl.key.JqrlKey} : 공통 기반 클래스. 인코딩 바이트를 복사해 보관하고, 상수 시간으로 비교한다.</li>
 * <li>{@link org.duckdns.hjow.jqrl.key.JqrlPublicKey} : 공개키 ({@code java.security.PublicKey})</li>
 * <li>{@link org.duckdns.hjow.jqrl.key.JqrlPrivateKey} : 개인키 ({@code java.security.PrivateKey}). 소거할 수 있다.</li>
 * <li>{@link org.duckdns.hjow.jqrl.key.JqrlSecretKey} : 대칭키 ({@code javax.crypto.SecretKey}). 소거할 수 있다.</li>
 * </ul>
 * <p>
 * 이후 단계의 ML-KEM, ML-DSA, SLH-DSA 키 클래스는 이 클래스들을 상속해 만든다.
 * </p>
 */
package org.duckdns.hjow.jqrl.key;
