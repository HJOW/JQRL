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
package org.duckdns.hjow.jqrl.hybrid;

import org.duckdns.hjow.jqrl.cipher.CipherCore;
import org.duckdns.hjow.jqrl.cipher.CoreCipherSpi;
import org.duckdns.hjow.jqrl.kem.MlKemParameterSet;

/**
 * 하이브리드 비대칭 암호화의 {@code Cipher} SPI 모음이다. JQRL Provider 에 다음 이름으로 등록되어 있다.
 * <p>
 * JDK 의 {@code Cipher.getInstance} 는 변환 이름을 {@code 알고리즘} 또는 {@code 알고리즘/모드/패딩} 두 가지 모양만 받는다.
 * 그래서 {@code ML-KEM-768/AES-256-GCM/NoPadding} 처럼 끝에 {@code /NoPadding} 을 붙인 이름으로 등록하였다.
 * ({@code JqrlCipher} 는 {@code /NoPadding} 이 없는 {@code ML-KEM-768/AES-256-GCM} 도 받는다.)
 * </p>
 * <ul>
 * <li>{@code ML-KEM-512/AES-256-GCM/NoPadding}, {@code ML-KEM-768/...}, {@code ML-KEM-1024/...} : 해당 셋의 키만 받는다.</li>
 * <li>{@code ML-KEM/AES-256-GCM/NoPadding} : 키가 가진 파라미터 셋을 따른다.</li>
 * <li>위 이름 각각에 {@code AES-256-GCM} 대신 {@code ChaCha20-Poly1305} 를 쓴 것</li>
 * </ul>
 * <pre>
 * Cipher c = Cipher.getInstance("ML-KEM-768/AES-256-GCM/NoPadding", "JQRL");   // 서명 검사를 하지 않는 JVM
 * c.init(Cipher.ENCRYPT_MODE, publicKey);
 * byte[] message = c.doFinal(plaintext);
 * c.init(Cipher.DECRYPT_MODE, privateKey);
 * byte[] plain = c.doFinal(message);
 * </pre>
 */
public abstract class HybridCipherSpi extends CoreCipherSpi {

    /**
     * SPI 를 만든다.
     *
     * @param core 엔진
     */
    protected HybridCipherSpi(CipherCore core) {
        super(core, "NONE", "NoPadding");
    }

    /**
     * 모드 이름 검사를 완화한다. 이 암호기의 "모드" 자리에는 AEAD 이름이 들어가므로 어떤 값이든 무시한다.
     *
     * @param m 모드 이름
     */
    @Override
    protected void engineSetMode(String m) {
        // 변환 이름 전체로 알고리즘이 정해지므로 별도로 모드를 바꾸지 않는다.
    }

    /**
     * 엔진을 만든다.
     *
     * @param set 파라미터 셋 ({@code null} 이면 키를 따른다)
     * @param aeadId AEAD 번호
     * @return 엔진
     */
    static CipherCore core(MlKemParameterSet set, int aeadId) {
        String kem = set == null ? "ML-KEM" : set.getName();
        String aead = aeadId == HybridEncryption.AEAD_AES_256_GCM ? "AES-256-GCM" : "ChaCha20-Poly1305";
        return new HybridCipherCore(kem + "/" + aead + "/NoPadding", set, aeadId);
    }

    /**
     * 변환 이름으로 하이브리드 엔진을 만든다. {@code JqrlCipher} 의 이름 해석에서 쓴다.
     *
     * @param normalized 대문자로 바꾸고 {@code -}, {@code _} 를 뺀 변환 이름 (예 : {@code MLKEM768/AES256GCM})
     * @return 엔진. 하이브리드 이름이 아니면 {@code null}
     */
    public static CipherCore createCore(String normalized) {
        String name = normalized;
        if (name.endsWith("/NOPADDING")) {
            name = name.substring(0, name.length() - "/NOPADDING".length());
        }
        int slash = name.indexOf('/');
        if (slash < 0 || !name.startsWith("MLKEM")) {
            return null;
        }
        String kemPart = name.substring(0, slash);
        int aeadId = HybridEncryption.aeadIdOf(name.substring(slash + 1));
        if (aeadId == 0) {
            return null;
        }
        MlKemParameterSet set = null;
        if (!"MLKEM".equals(kemPart)) {
            set = MlKemParameterSet.find(kemPart);
            if (set == null) {
                return null;
            }
        }
        return core(set, aeadId);
    }

    /**
     * 범용(키를 따름) + AES-256-GCM.
     */
    public static final class AnyAes extends HybridCipherSpi {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public AnyAes() {
            super(core(null, HybridEncryption.AEAD_AES_256_GCM));
        }
    }

    /**
     * 범용(키를 따름) + ChaCha20-Poly1305.
     */
    public static final class AnyChaCha extends HybridCipherSpi {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public AnyChaCha() {
            super(core(null, HybridEncryption.AEAD_CHACHA20_POLY1305));
        }
    }

    /**
     * ML-KEM-512 + AES-256-GCM.
     */
    public static final class MlKem512Aes extends HybridCipherSpi {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public MlKem512Aes() {
            super(core(MlKemParameterSet.ML_KEM_512, HybridEncryption.AEAD_AES_256_GCM));
        }
    }

    /**
     * ML-KEM-512 + ChaCha20-Poly1305.
     */
    public static final class MlKem512ChaCha extends HybridCipherSpi {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public MlKem512ChaCha() {
            super(core(MlKemParameterSet.ML_KEM_512, HybridEncryption.AEAD_CHACHA20_POLY1305));
        }
    }

    /**
     * ML-KEM-768 + AES-256-GCM.
     */
    public static final class MlKem768Aes extends HybridCipherSpi {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public MlKem768Aes() {
            super(core(MlKemParameterSet.ML_KEM_768, HybridEncryption.AEAD_AES_256_GCM));
        }
    }

    /**
     * ML-KEM-768 + ChaCha20-Poly1305.
     */
    public static final class MlKem768ChaCha extends HybridCipherSpi {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public MlKem768ChaCha() {
            super(core(MlKemParameterSet.ML_KEM_768, HybridEncryption.AEAD_CHACHA20_POLY1305));
        }
    }

    /**
     * ML-KEM-1024 + AES-256-GCM.
     */
    public static final class MlKem1024Aes extends HybridCipherSpi {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public MlKem1024Aes() {
            super(core(MlKemParameterSet.ML_KEM_1024, HybridEncryption.AEAD_AES_256_GCM));
        }
    }

    /**
     * ML-KEM-1024 + ChaCha20-Poly1305.
     */
    public static final class MlKem1024ChaCha extends HybridCipherSpi {
        /**
         * Provider 가 부르는 기본 생성자이다.
         */
        public MlKem1024ChaCha() {
            super(core(MlKemParameterSet.ML_KEM_1024, HybridEncryption.AEAD_CHACHA20_POLY1305));
        }
    }
}
