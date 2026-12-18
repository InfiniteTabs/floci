package io.floci.aws.services.kms;

import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.IamEnforcementProfile;
import io.floci.aws.testing.PartitionCleanup;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.RestAssured;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.kms.KmsClient;
import software.amazon.awssdk.services.kms.model.DataKeySpec;
import software.amazon.awssdk.services.kms.model.GenerateDataKeyResponse;
import software.amazon.awssdk.services.kms.model.GrantOperation;
import software.amazon.awssdk.services.kms.model.KmsException;

import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static org.junit.jupiter.api.Assertions.*;

/**
 * A principal of one account using a key another account owns through the key's policy, as AWS serves it: a call AWS
 * allows across accounts, naming the key by its key or alias ARN, acts on the owner's key when the key policy and
 * the caller's identity policy both allow it, and is refused when either does not.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class KmsCrossAccountKeyPolicyIamIntegrationTest {

    private static final String OWNER = "111111111111";
    private static final String CALLER = "222222222222";

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @Test
    void aCallOnAnotherAccountsKeyActsOnItWhenBothPoliciesAllowIt() {
        KmsClient owner = AwsTestClients.create(KmsClient.builder(), OWNER, Region.US_EAST_1);
        cleanup.register(owner::close);
        String granted = "granted-" + UUID.randomUUID();
        String unlisted = "unlisted-" + UUID.randomUUID();
        String withoutIdentityPolicy = "no-identity-" + UUID.randomUUID();
        // A key policy may name only principals that exist.
        EnforcementFixtures.UserCredentials grantedKeys = EnforcementFixtures.createUser(
                cleanup, RestAssured.port, auth(CALLER, "iam"), granted);
        EnforcementFixtures.UserCredentials unlistedKeys = EnforcementFixtures.createUser(
                cleanup, RestAssured.port, auth(CALLER, "iam"), unlisted);
        EnforcementFixtures.UserCredentials withoutIdentityPolicyKeys = EnforcementFixtures.createUser(
                cleanup, RestAssured.port, auth(CALLER, "iam"), withoutIdentityPolicy);
        String keyArn = owner.createKey(b -> b.policy("""
                {"Version": "2012-10-17", "Statement": [
                 {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::%1$s:root"}, "Action": "kms:*",
                  "Resource": "*"},
                 {"Effect": "Allow",
                  "Principal": {"AWS": ["arn:aws:iam::%2$s:user/%3$s", "arn:aws:iam::%2$s:user/%4$s"]},
                  "Action": ["kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey*", "kms:DescribeKey"],
                  "Resource": "*"}]}
                """.formatted(OWNER, CALLER, granted, withoutIdentityPolicy))).keyMetadata().arn();
        cleanup.register(() -> owner.scheduleKeyDeletion(b -> b.keyId(keyArn).pendingWindowInDays(7)));
        String alias = "alias/shared-" + UUID.randomUUID();
        owner.createAlias(b -> b.aliasName(alias).targetKeyId(keyArn));
        cleanup.register(() -> owner.deleteAlias(b -> b.aliasName(alias)));
        String aliasArn = "arn:aws:kms:us-east-1:" + OWNER + ":" + alias;

        String identityPolicy = """
                {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "kms:*",
                 "Resource": "%s"}]}
                """.formatted(keyArn);
        EnforcementFixtures.putUserPolicy(RestAssured.port, auth(CALLER, "iam"), granted, "key", identityPolicy);
        EnforcementFixtures.putUserPolicy(RestAssured.port, auth(CALLER, "iam"), unlisted, "key", identityPolicy);

        try (KmsClient caller = client(grantedKeys);
             KmsClient notListed = client(unlistedKeys);
             KmsClient noIdentity = client(withoutIdentityPolicyKeys)) {
            assertEquals(keyArn, caller.describeKey(b -> b.keyId(keyArn)).keyMetadata().arn());
            GenerateDataKeyResponse dataKey = caller.generateDataKey(
                    b -> b.keyId(keyArn).keySpec(DataKeySpec.AES_256));
            assertEquals(keyArn, dataKey.keyId());
            assertEquals(dataKey.plaintext(), caller.decrypt(
                    b -> b.keyId(keyArn).ciphertextBlob(dataKey.ciphertextBlob())).plaintext());

            SdkBytes secret = SdkBytes.fromUtf8String("cross-account");
            SdkBytes encrypted = caller.encrypt(b -> b.keyId(aliasArn).plaintext(secret)).ciphertextBlob();
            assertEquals(secret, owner.decrypt(b -> b.ciphertextBlob(encrypted)).plaintext(),
                    "the caller's ciphertext is the owner's key's");

            assertDenied(() -> caller.createGrant(b -> b.keyId(keyArn)
                    .granteePrincipal("arn:aws:iam::" + CALLER + ":user/" + granted)
                    .operations(GrantOperation.DECRYPT)));
            assertDenied(() -> notListed.generateDataKey(b -> b.keyId(keyArn).keySpec(DataKeySpec.AES_256)));
            assertDenied(() -> noIdentity.generateDataKey(b -> b.keyId(keyArn).keySpec(DataKeySpec.AES_256)));
        }
    }

    @Test
    void anIdentityPolicyAloneDoesNotReachAnotherAccountsKey() {
        KmsClient owner = AwsTestClients.create(KmsClient.builder(), OWNER, Region.US_EAST_1);
        cleanup.register(owner::close);
        String keyArn = owner.createKey(b -> b.description("its default policy grants its own account only"))
                .keyMetadata().arn();
        cleanup.register(() -> owner.scheduleKeyDeletion(b -> b.keyId(keyArn).pendingWindowInDays(7)));
        String name = "identity-only-" + UUID.randomUUID();
        EnforcementFixtures.UserCredentials keys = EnforcementFixtures.createUser(
                cleanup, RestAssured.port, auth(CALLER, "iam"), name);
        EnforcementFixtures.putUserPolicy(RestAssured.port, auth(CALLER, "iam"), name, "key", """
                {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "kms:*",
                 "Resource": "%s"}]}
                """.formatted(keyArn));

        try (KmsClient caller = client(keys)) {
            assertDenied(() -> caller.describeKey(b -> b.keyId(keyArn)));
            assertDenied(() -> caller.generateDataKey(b -> b.keyId(keyArn).keySpec(DataKeySpec.AES_256)));
        }
    }

    /**
     * AWS takes an alias ARN of another account's key only where the operation takes an alias at all: the
     * cryptographic operations, DescribeKey and GetPublicKey. The grant calls and GetKeyRotationStatus need the key
     * ARN, across accounts as within one, even when both policies grant the call.
     */
    @Test
    void theGrantAndRotationCallsTakeTheKeyArnAndNotAnAliasArn() {
        KmsClient owner = AwsTestClients.create(KmsClient.builder(), OWNER, Region.US_EAST_1);
        cleanup.register(owner::close);
        String name = "grants-" + UUID.randomUUID();
        EnforcementFixtures.UserCredentials keys = EnforcementFixtures.createUser(
                cleanup, RestAssured.port, auth(CALLER, "iam"), name);
        String keyArn = owner.createKey(b -> b.policy("""
                {"Version": "2012-10-17", "Statement": [
                 {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::%1$s:root"}, "Action": "kms:*",
                  "Resource": "*"},
                 {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::%2$s:user/%3$s"},
                  "Action": ["kms:CreateGrant", "kms:ListGrants", "kms:RevokeGrant", "kms:GetKeyRotationStatus"],
                  "Resource": "*"}]}
                """.formatted(OWNER, CALLER, name))).keyMetadata().arn();
        cleanup.register(() -> owner.scheduleKeyDeletion(b -> b.keyId(keyArn).pendingWindowInDays(7)));
        String alias = "alias/grants-" + UUID.randomUUID();
        owner.createAlias(b -> b.aliasName(alias).targetKeyId(keyArn));
        cleanup.register(() -> owner.deleteAlias(b -> b.aliasName(alias)));
        String aliasArn = "arn:aws:kms:us-east-1:" + OWNER + ":" + alias;
        EnforcementFixtures.putUserPolicy(RestAssured.port, auth(CALLER, "iam"), name, "key", """
                {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "kms:*", "Resource": "*"}]}
                """);
        String grantee = "arn:aws:iam::" + CALLER + ":user/" + name;

        try (KmsClient caller = client(keys)) {
            assertFalse(caller.getKeyRotationStatus(b -> b.keyId(keyArn)).keyRotationEnabled());
            String grantId = caller.createGrant(b -> b.keyId(keyArn).granteePrincipal(grantee)
                    .operations(GrantOperation.DECRYPT)).grantId();
            assertEquals(1, caller.listGrants(b -> b.keyId(keyArn)).grants().size());

            assertAliasRefused(() -> caller.getKeyRotationStatus(b -> b.keyId(aliasArn)));
            assertAliasRefused(() -> caller.createGrant(b -> b.keyId(aliasArn).granteePrincipal(grantee)
                    .operations(GrantOperation.DECRYPT)));
            assertAliasRefused(() -> caller.listGrants(b -> b.keyId(aliasArn)));
            assertAliasRefused(() -> caller.revokeGrant(b -> b.keyId(aliasArn).grantId(grantId)));

            caller.revokeGrant(b -> b.keyId(keyArn).grantId(grantId));
            assertTrue(caller.listGrants(b -> b.keyId(keyArn)).grants().isEmpty());
        }
    }

    private static void assertAliasRefused(Runnable call) {
        KmsException refused = assertThrows(KmsException.class, call::run);
        assertEquals("InvalidArnException", refused.awsErrorDetails().errorCode(),
                refused.awsErrorDetails().errorMessage());
    }

    private KmsClient client(EnforcementFixtures.UserCredentials credentials) {
        return AwsTestClients.create(KmsClient.builder(), credentials.accessKeyId(),
                credentials.secretAccessKey(), Region.US_EAST_1);
    }

    private static void assertDenied(Runnable call) {
        KmsException denied = assertThrows(KmsException.class, call::run);
        assertEquals("AccessDeniedException", denied.awsErrorDetails().errorCode(),
                denied.awsErrorDetails().errorMessage());
    }
}
