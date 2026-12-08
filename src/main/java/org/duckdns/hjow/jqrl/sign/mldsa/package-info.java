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
 * ML-DSA(NIST FIPS 204, 격자 기반 전자서명)를 제공하는 패키지이다. ML-DSA-44, ML-DSA-65, ML-DSA-87 을 지원한다.
 * <ul>
 * <li>{@link org.duckdns.hjow.jqrl.sign.mldsa.MlDsa} : 바이트 배열 수준의 연산 (키 생성, 서명, 검증)</li>
 * <li>{@link org.duckdns.hjow.jqrl.sign.mldsa.MlDsaParameterSet} : 파라미터 셋</li>
 * <li>{@link org.duckdns.hjow.jqrl.sign.mldsa.MlDsaPublicKey}, {@link org.duckdns.hjow.jqrl.sign.mldsa.MlDsaPrivateKey} : 키 객체</li>
 * <li>{@code MlDsaSignature}, {@code MlDsaKeyPairGenerator}, {@code MlDsaKeyFactory} : JCA SPI. Provider 에 등록되어 있다.</li>
 * </ul>
 * <p>
 * 서명은 기본적으로 무작위 값을 섞는 hedged 방식이다. 결정적(deterministic) 방식과 사전 해시(HashML-DSA)는
 * {@link org.duckdns.hjow.jqrl.spec.SignatureParameterSpec} 으로 고른다.
 * </p>
 */
package org.duckdns.hjow.jqrl.sign.mldsa;
