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
package org.duckdns.hjow.jqrl.bench;

import java.security.MessageDigest;
import java.security.SecureRandom;

import org.duckdns.hjow.jqrl.digest.KeccakDigest;
import org.duckdns.hjow.jqrl.digest.Shake;
import org.duckdns.hjow.jqrl.kem.MlKem;
import org.duckdns.hjow.jqrl.kem.MlKemParameterSet;
import org.duckdns.hjow.jqrl.sign.mldsa.MlDsa;
import org.duckdns.hjow.jqrl.sign.mldsa.MlDsaParameterSet;
import org.duckdns.hjow.jqrl.sign.slhdsa.SlhDsa;
import org.duckdns.hjow.jqrl.sign.slhdsa.SlhDsaParameterSet;
import org.duckdns.hjow.jqrl.symmetric.AesGcm;
import org.duckdns.hjow.jqrl.symmetric.ChaCha20Poly1305;

/**
 * 연산별 처리 속도를 재는 간단한 성능 측정 프로그램이다. 시험({@code mvn test})에서는 실행되지 않는다.
 * <pre>
 * java -cp target/classes:target/test-classes org.duckdns.hjow.jqrl.bench.Bench
 * java -Dbench.slow=true -cp ... org.duckdns.hjow.jqrl.bench.Bench      (느린 SLH-DSA 셋까지 측정)
 * </pre>
 * 각 연산을 충분히 예열한 뒤 일정 시간 동안 반복해서 평균을 낸다. 결과는 표준 출력에 한 줄씩 낸다.
 * 값은 PC 와 JVM 에 따라 크게 달라지므로 같은 PC 에서 JDK 끼리 비교하는 용도로 쓴다.
 */
public final class Bench {

    /**
     * 측정에 쓰는 최소 시간(밀리초)이다.
     */
    private static final long MIN_MILLIS = 800;

    /**
     * 인스턴스를 만들 수 없다. {@code main} 만 쓴다.
     */
    private Bench() {
    }

    /**
     * 측정할 한 가지 연산이다.
     */
    private interface Task {
        /**
         * 연산을 한 번 실행한다.
         *
         * @throws Exception 연산에 실패한 경우
         */
        void run() throws Exception;
    }

    /**
     * 연산을 예열하고 반복해서 한 번에 걸리는 평균 시간을 잰다.
     *
     * @param task 연산
     * @param warmup 예열 횟수
     * @return 한 번에 걸린 시간(밀리초)
     * @throws Exception 연산에 실패한 경우
     */
    private static double time(Task task, int warmup) throws Exception {
        for (int i = 0; i < warmup; i++) {
            task.run();
        }
        long start = System.nanoTime();
        long count = 0;
        while (System.nanoTime() - start < MIN_MILLIS * 1000000L || count < 3) {
            task.run();
            count++;
        }
        return (System.nanoTime() - start) / 1e6 / count;
    }

    /**
     * 처리량(MiB/s)을 출력한다.
     *
     * @param name 이름
     * @param bytes 한 번에 처리하는 바이트 수
     * @param millis 한 번에 걸린 시간(밀리초)
     */
    private static void throughput(String name, int bytes, double millis) {
        System.out.println(String.format("%-34s %10.1f MiB/s", name, bytes / 1048576.0 / (millis / 1000.0)));
    }

    /**
     * 연산 시간(밀리초)을 출력한다.
     *
     * @param name 이름
     * @param millis 한 번에 걸린 시간(밀리초)
     */
    private static void latency(String name, double millis) {
        System.out.println(String.format("%-34s %10.3f ms", name, millis));
    }

    /**
     * 모든 측정을 실행한다.
     *
     * @param args 사용하지 않는다.
     * @throws Exception 측정에 실패한 경우
     */
    public static void main(String[] args) throws Exception {
        System.out.println("java.version=" + System.getProperty("java.version") + " vm=" + System.getProperty("java.vm.name"));
        final SecureRandom random = new SecureRandom();
        final byte[] data = new byte[1 << 16];
        random.nextBytes(data);

        throughput("SHA3-256 (JQRL)", data.length, time(new Task() {
            public void run() {
                new KeccakDigest.Sha3_256().digest(data);
            }
        }, 20));
        throughput("SHA-256 (JDK)", data.length, time(new Task() {
            public void run() throws Exception {
                MessageDigest.getInstance("SHA-256").digest(data);
            }
        }, 20));
        throughput("SHAKE128 (JQRL)", data.length, time(new Task() {
            public void run() {
                Shake.shake128(data, 32);
            }
        }, 20));

        final byte[] key = new byte[32];
        final byte[] nonce = new byte[12];
        throughput("AES-256-GCM 암호화 (JQRL)", data.length, time(new Task() {
            public void run() {
                new AesGcm().encrypt(key, nonce, null, data, 16);
            }
        }, 3));
        throughput("ChaCha20-Poly1305 암호화 (JQRL)", data.length, time(new Task() {
            public void run() {
                new ChaCha20Poly1305().encrypt(key, nonce, null, data, 16);
            }
        }, 20));

        MlKemParameterSet[] kems = MlKemParameterSet.values();
        for (int i = 0; i < kems.length; i++) {
            final MlKemParameterSet set = kems[i];
            final byte[][] pair = MlKem.generateKeyPair(set, random);
            final byte[][] enc = MlKem.encapsulate(set, pair[0], random);
            latency(set.getName() + " 키 생성", time(new Task() {
                public void run() {
                    MlKem.generateKeyPair(set, random);
                }
            }, 300));
            latency(set.getName() + " 캡슐화", time(new Task() {
                public void run() {
                    MlKem.encapsulate(set, pair[0], random);
                }
            }, 300));
            latency(set.getName() + " 역캡슐화", time(new Task() {
                public void run() {
                    MlKem.decapsulate(set, pair[1], enc[1]);
                }
            }, 300));
        }

        final byte[] message = new byte[100];
        MlDsaParameterSet[] dsas = MlDsaParameterSet.values();
        for (int i = 0; i < dsas.length; i++) {
            final MlDsaParameterSet set = dsas[i];
            final byte[][] pair = MlDsa.generateKeyPair(set, random);
            final byte[] signature = MlDsa.sign(set, pair[1], message, null, random);
            latency(set.getName() + " 키 생성", time(new Task() {
                public void run() {
                    MlDsa.generateKeyPair(set, random);
                }
            }, 100));
            latency(set.getName() + " 서명", time(new Task() {
                public void run() {
                    MlDsa.sign(set, pair[1], message, null, random);
                }
            }, 100));
            latency(set.getName() + " 검증", time(new Task() {
                public void run() {
                    MlDsa.verify(set, pair[0], message, null, signature);
                }
            }, 100));
        }

        boolean slow = Boolean.getBoolean("bench.slow");
        SlhDsaParameterSet[] slhs = SlhDsaParameterSet.values();
        for (int i = 0; i < slhs.length; i++) {
            final SlhDsaParameterSet set = slhs[i];
            if (!slow && set.getName().endsWith("s")) {
                continue;
            }
            final byte[][] pair = SlhDsa.generateKeyPair(set, random);
            final byte[] signature = SlhDsa.sign(set, pair[1], message, null, random);
            latency(set.getName() + " 키 생성", time(new Task() {
                public void run() {
                    SlhDsa.generateKeyPair(set, random);
                }
            }, 2));
            latency(set.getName() + " 서명", time(new Task() {
                public void run() {
                    SlhDsa.sign(set, pair[1], message, null, random);
                }
            }, 2));
            latency(set.getName() + " 검증", time(new Task() {
                public void run() {
                    SlhDsa.verify(set, pair[0], message, null, signature);
                }
            }, 20));
        }
    }
}
