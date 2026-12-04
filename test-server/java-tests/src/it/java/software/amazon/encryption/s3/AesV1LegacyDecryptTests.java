/*
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package software.amazon.encryption.s3;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;
import static software.amazon.encryption.s3.TestUtils.*;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.stream.Stream;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

import com.amazonaws.services.s3.AmazonS3Encryption;
import com.amazonaws.services.s3.AmazonS3EncryptionClient;
import com.amazonaws.services.s3.model.CryptoConfiguration;
import com.amazonaws.services.s3.model.CryptoMode;
import com.amazonaws.services.s3.model.CryptoStorageMode;
import com.amazonaws.services.s3.model.EncryptionMaterials;
import com.amazonaws.services.s3.model.StaticEncryptionMaterialsProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.opentest4j.TestAbortedException;
import software.amazon.encryption.s3.TestUtils.LanguageServerTarget;
import software.amazon.encryption.s3.client.S3ECTestServerClient;
import software.amazon.encryption.s3.model.CommitmentPolicy;
import software.amazon.encryption.s3.model.CreateClientInput;
import software.amazon.encryption.s3.model.EncryptionAlgorithm;
import software.amazon.encryption.s3.model.GetObjectInput;
import software.amazon.encryption.s3.model.GetObjectOutput;
import software.amazon.encryption.s3.model.KeyMaterial;
import software.amazon.encryption.s3.model.S3ECConfig;
import software.amazon.encryption.s3.model.S3EncryptionClientError;

/**
 * Verifies that V1 objects whose data key is wrapped with a raw AES key can be
 * decrypted by all raw-AES-capable runtimes when legacy wrapping algorithms are enabled,
 * and are rejected when legacy wrapping algorithms are disabled.
 *
 * Encrypt: Java V1 client with an AES key, in two modes:
 *   - AuthenticatedEncryption: AESWrap (RFC 3394) key wrap + AES-GCM content encryption
 *   - EncryptionOnly: AES/ECB key wrap + AES-CBC content encryption
 * Decrypt: Each raw-AES-capable runtime × commitment policy matrix
 */
public class AesV1LegacyDecryptTests {

    private static SecretKey aesKey;
    private static String aesWrapObjectKey;
    private static String aesEcbObjectKey;
    private static final String INPUT = "test-data-for-aes-v1-legacy-decrypt";

    @BeforeAll
    static void setup() throws Exception {
        validateServersRunning();

        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(256);
        aesKey = keyGen.generateKey();

        // AuthenticatedEncryption: the V1 client wraps the data key with AESWrap
        aesWrapObjectKey = appendTestSuffix("aes-wrap-v1-legacy-decrypt");
        v1Client(CryptoMode.AuthenticatedEncryption).putObject(BUCKET, aesWrapObjectKey, INPUT);

        // EncryptionOnly: the V1 client wraps the data key with AES/ECB and records no wrapping algorithm
        aesEcbObjectKey = appendTestSuffix("aes-ecb-v1-legacy-decrypt");
        v1Client(CryptoMode.EncryptionOnly).putObject(BUCKET, aesEcbObjectKey, INPUT);
    }

    private static AmazonS3Encryption v1Client(CryptoMode mode) {
        return AmazonS3EncryptionClient.encryptionBuilder()
                .withCryptoConfiguration(new CryptoConfiguration(mode)
                        .withStorageMode(CryptoStorageMode.ObjectMetadata))
                .withEncryptionMaterials(new StaticEncryptionMaterialsProvider(
                        new EncryptionMaterials(aesKey)))
                .build();
    }

    static Stream<Arguments> aesRuntimeAndPolicyMatrix() {
        List<Object[]> allConfigs = List.of(
                new Object[]{"forbid-encrypt-allow-decrypt-policy",
                        CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT,
                        EncryptionAlgorithm.ALG_AES_256_GCM_IV12_TAG16_NO_KDF},
                new Object[]{"require-encrypt-allow-decrypt-policy",
                        CommitmentPolicy.REQUIRE_ENCRYPT_ALLOW_DECRYPT,
                        EncryptionAlgorithm.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY}
        );

        List<Object[]> transitionConfigs = allConfigs.subList(0, 1);

        // Transition versions only support FORBID_ENCRYPT_ALLOW_DECRYPT (no key commitment),
        // so they get a single config. Improved versions get both policies.
        return clientsRawAesForTest().flatMap(langArg -> {
            LanguageServerTarget lang = (LanguageServerTarget) langArg.get()[0];
            var configs = TRANSITION_VERSIONS.contains(lang.getLanguageName())
                    ? transitionConfigs : allConfigs;
            return configs.stream().map(cfg -> Arguments.of(lang, cfg[0], cfg[1], cfg[2]));
        });
    }

    @ParameterizedTest(name = "Encrypt: Java-V1-AESWrap, Decrypt: {0} / {1}")
    @MethodSource("aesRuntimeAndPolicyMatrix")
    void canDecryptV1AesWrapObjectWithLegacyEnabled(LanguageServerTarget language, String configName,
                                                    CommitmentPolicy policy, EncryptionAlgorithm algo) {
        if (AES_WRAP_DECRYPT_UNSUPPORTED.contains(language.getLanguageName())) {
            throw new TestAbortedException(String.format("%s does not support decrypting AESWrap", language.getLanguageName()));
        }
        assertDecrypts(language, policy, algo, aesWrapObjectKey);
    }

    @ParameterizedTest(name = "Encrypt: Java-V1-AESWrap, Decrypt: {0} / {1}")
    @MethodSource("aesRuntimeAndPolicyMatrix")
    void cannotDecryptV1AesWrapObjectWithLegacyDisabled(LanguageServerTarget language, String configName,
                                                        CommitmentPolicy policy, EncryptionAlgorithm algo) {
        if (AES_WRAP_DECRYPT_UNSUPPORTED.contains(language.getLanguageName())) {
            throw new TestAbortedException(String.format("%s does not support decrypting AESWrap", language.getLanguageName()));
        }
        assertRejected(language, policy, algo, aesWrapObjectKey, "AESWrap");
    }

    @ParameterizedTest(name = "Encrypt: Java-V1-AES-ECB, Decrypt: {0} / {1}")
    @MethodSource("aesRuntimeAndPolicyMatrix")
    void canDecryptV1AesEcbObjectWithLegacyEnabled(LanguageServerTarget language, String configName,
                                                   CommitmentPolicy policy, EncryptionAlgorithm algo) {
        if (V1_FORMAT_DECRYPT_UNSUPPORTED.contains(language.getLanguageName())) {
            throw new TestAbortedException(String.format("%s does not support decrypting V1 format objects", language.getLanguageName()));
        }
        assertDecrypts(language, policy, algo, aesEcbObjectKey);
    }

    @ParameterizedTest(name = "Encrypt: Java-V1-AES-ECB, Decrypt: {0} / {1}")
    @MethodSource("aesRuntimeAndPolicyMatrix")
    void cannotDecryptV1AesEcbObjectWithLegacyDisabled(LanguageServerTarget language, String configName,
                                                       CommitmentPolicy policy, EncryptionAlgorithm algo) {
        if (V1_FORMAT_DECRYPT_UNSUPPORTED.contains(language.getLanguageName())) {
            throw new TestAbortedException(String.format("%s does not support decrypting V1 format objects", language.getLanguageName()));
        }
        assertRejected(language, policy, algo, aesEcbObjectKey, "AES");
    }

    private static void assertDecrypts(LanguageServerTarget language, CommitmentPolicy policy,
                                       EncryptionAlgorithm algo, String objectKey) {
        S3ECTestServerClient client = testServerClientFor(language);
        String clientId = createAesClient(client, policy, algo, true, true);

        GetObjectOutput output = client.getObject(GetObjectInput.builder()
                .clientID(clientId)
                .bucket(BUCKET)
                .key(objectKey)
                .build());

        assertEquals(INPUT, StandardCharsets.UTF_8.decode(output.getBody()).toString());
    }

    private static void assertRejected(LanguageServerTarget language, CommitmentPolicy policy,
                                       EncryptionAlgorithm algo, String objectKey, String wrappingAlgorithm) {
        S3ECTestServerClient client = testServerClientFor(language);
        // Some languages use a single SecurityProfile toggle, so both must be false.
        // The others keep legacy content modes on, so the legacy key wrap is the only reason to fail.
        boolean securityProfile = LANGUAGES_WITH_SECURITY_PROFILE.contains(language.getLanguageName());
        String clientId = createAesClient(client, policy, algo, !securityProfile, false);

        try {
            client.getObject(GetObjectInput.builder()
                    .clientID(clientId)
                    .bucket(BUCKET)
                    .key(objectKey)
                    .build());
            fail("Expected exception!");
        } catch (S3EncryptionClientError e) {
            if (securityProfile) {
                assertTrue(e.getMessage().contains("The requested object is encrypted with V1 encryption schemas that have been disabled by client configuration"), "Actual error: " + e.getMessage());
            } else {
                assertTrue(e.getMessage().contains("Enable legacy wrapping algorithms to use legacy key wrapping algorithm: " + wrappingAlgorithm), "Actual error: " + e.getMessage());
            }
        }
    }

    private static String createAesClient(S3ECTestServerClient client, CommitmentPolicy policy, EncryptionAlgorithm algo,
                                          boolean legacyUnauthenticatedModes, boolean legacyWrappingAlgorithms) {
        KeyMaterial aesKeyMaterial = KeyMaterial.builder()
                .aesKey(ByteBuffer.wrap(aesKey.getEncoded()))
                .build();

        return client.createClient(CreateClientInput.builder()
                .config(S3ECConfig.builder()
                        .keyMaterial(aesKeyMaterial)
                        .commitmentPolicy(policy)
                        .encryptionAlgorithm(algo)
                        .enableLegacyUnauthenticatedModes(legacyUnauthenticatedModes)
                        .enableLegacyWrappingAlgorithms(legacyWrappingAlgorithms)
                        .build())
                .build()).getClientId();
    }
}
