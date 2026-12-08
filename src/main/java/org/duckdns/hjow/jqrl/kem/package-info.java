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
 * 키 캡슐화 메커니즘(KEM) 패키지이다. NIST FIPS 203 의 ML-KEM(ML-KEM-512, ML-KEM-768, ML-KEM-1024)을 제공한다.
 * <ul>
 * <li>{@link org.duckdns.hjow.jqrl.kem.MlKem} : 바이트 배열 수준의 ML-KEM 연산 (키 생성, 캡슐화, 역캡슐화)</li>
 * <li>{@link org.duckdns.hjow.jqrl.kem.MlKemParameterSet} : 파라미터 셋 (512 / 768 / 1024)</li>
 * <li>{@link org.duckdns.hjow.jqrl.kem.MlKemPublicKey}, {@link org.duckdns.hjow.jqrl.kem.MlKemPrivateKey} :
 *     {@code java.security} 키 객체 (X.509 / PKCS#8 인코딩)</li>
 * <li>{@link org.duckdns.hjow.jqrl.kem.JqrlKem} : Java 21 의 {@code javax.crypto.KEM} 과 같은 모양의 API</li>
 * <li>{@code MlKemKeyPairGenerator}, {@code MlKemKeyFactory} : JCA SPI. Provider 에 등록되어 있다.</li>
 * </ul>
 * <p>
 * 이 패키지의 엔진 객체는 스레드에 안전하지 않다. 키 객체는 불변이다.
 * </p>
 */
package org.duckdns.hjow.jqrl.kem;
