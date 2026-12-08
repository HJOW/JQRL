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
 * 하이브리드 비대칭 암호화 패키지이다. KEM(ML-KEM)으로 공유 비밀을 만들고, HKDF 로 키를 유도해,
 * 대칭 AEAD(AES-256-GCM 또는 ChaCha20-Poly1305)로 데이터를 암호화한다. 암호문 형식은 {@code docs/HYBRID_FORMAT.md} 에 있다.
 * <p>
 * 사용법은 {@code Cipher} 와 같다. 예 : {@code Cipher.getInstance("ML-KEM-768/AES-256-GCM", "JQRL")} 또는
 * {@code JqrlCipher.getInstance("ML-KEM-768/AES-256-GCM")}.
 * </p>
 */
package org.duckdns.hjow.jqrl.hybrid;
