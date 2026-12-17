package io.floci.aws.services.dynamodb;

import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.IamEnforcementProfile;
import io.floci.aws.testing.PartitionCleanup;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.RestAssured;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.dynamodb.DynamoDbClient;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.awssdk.services.dynamodb.model.BillingMode;
import software.amazon.awssdk.services.dynamodb.model.DynamoDbException;
import software.amazon.awssdk.services.dynamodb.model.KeyType;
import software.amazon.awssdk.services.dynamodb.model.ScalarAttributeType;

import java.util.Map;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static org.junit.jupiter.api.Assertions.*;

/**
 * A principal of one account reaching a table another account owns through the table's resource policy, as AWS
 * serves it: the item call acts on the owner's table when the table's policy and the caller's identity policy both
 * allow it, and is refused when either does not.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class DynamoDbCrossAccountResourcePolicyIamIntegrationTest {

    private static final String OWNER = "111111111111";
    private static final String CALLER = "222222222222";

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    @Test
    void anItemCallOnAnotherAccountsTableActsOnItWhenBothPoliciesAllowIt() {
        String table = "cross-account-" + UUID.randomUUID();
        DynamoDbClient owner = AwsTestClients.create(DynamoDbClient.builder(), OWNER, Region.US_EAST_1);
        cleanup.register(owner::close);
        String tableArn = owner.createTable(b -> b.tableName(table)
                        .keySchema(k -> k.attributeName("pk").keyType(KeyType.HASH))
                        .attributeDefinitions(a -> a.attributeName("pk").attributeType(ScalarAttributeType.S))
                        .billingMode(BillingMode.PAY_PER_REQUEST))
                .tableDescription().tableArn();
        cleanup.register(() -> owner.deleteTable(b -> b.tableName(table)));

        String granted = "granted-" + UUID.randomUUID();
        String unlisted = "unlisted-" + UUID.randomUUID();
        String withoutIdentityPolicy = "no-identity-" + UUID.randomUUID();
        EnforcementFixtures.UserCredentials grantedKeys = EnforcementFixtures.createUser(
                cleanup, RestAssured.port, auth(CALLER, "iam"), granted);
        EnforcementFixtures.UserCredentials unlistedKeys = EnforcementFixtures.createUser(
                cleanup, RestAssured.port, auth(CALLER, "iam"), unlisted);
        EnforcementFixtures.UserCredentials withoutIdentityPolicyKeys = EnforcementFixtures.createUser(
                cleanup, RestAssured.port, auth(CALLER, "iam"), withoutIdentityPolicy);
        String identityPolicy = """
                {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "dynamodb:*",
                 "Resource": "%s"}]}
                """.formatted(tableArn);
        EnforcementFixtures.putUserPolicy(RestAssured.port, auth(CALLER, "iam"), granted, "table", identityPolicy);
        EnforcementFixtures.putUserPolicy(RestAssured.port, auth(CALLER, "iam"), unlisted, "table", identityPolicy);
        owner.putResourcePolicy(b -> b.resourceArn(tableArn).policy("""
                {"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
                 "Principal": {"AWS": ["arn:aws:iam::%1$s:user/%2$s", "arn:aws:iam::%1$s:user/%3$s"]},
                 "Action": ["dynamodb:PutItem", "dynamodb:GetItem", "dynamodb:Query"], "Resource": "%4$s",
                 "Condition": {"ForAllValues:StringLike": {"dynamodb:LeadingKeys": ["%1$s#*"]}}}]}
                """.formatted(CALLER, granted, withoutIdentityPolicy, tableArn)));

        Map<String, AttributeValue> own = Map.of("pk", AttributeValue.fromS(CALLER + "#a"));
        try (DynamoDbClient caller = client(grantedKeys);
             DynamoDbClient notListed = client(unlistedKeys);
             DynamoDbClient noIdentity = client(withoutIdentityPolicyKeys)) {
            caller.putItem(b -> b.tableName(tableArn).item(own));

            assertEquals(own, caller.getItem(b -> b.tableName(tableArn).key(own)).item());
            assertEquals(1, caller.query(b -> b.tableName(tableArn).keyConditionExpression("pk = :pk")
                    .expressionAttributeValues(Map.of(":pk", own.get("pk")))).count());
            assertEquals(own, owner.getItem(b -> b.tableName(table).key(own)).item());
            assertDenied("no resource-based policy allows the dynamodb:PutItem action",
                    () -> caller.putItem(b -> b.tableName(tableArn)
                            .item(Map.of("pk", AttributeValue.fromS(OWNER + "#a")))));
            assertDenied("no resource-based policy allows the dynamodb:Scan action",
                    () -> caller.scan(b -> b.tableName(tableArn)));
            assertDenied("no resource-based policy allows the dynamodb:PutItem action",
                    () -> notListed.putItem(b -> b.tableName(tableArn).item(own)));
            assertDenied("no identity-based policy allows the dynamodb:PutItem action",
                    () -> noIdentity.putItem(b -> b.tableName(tableArn).item(own)));
            assertEquals(1, owner.scan(b -> b.tableName(table)).count());
        }
    }

    @Test
    void anIdentityPolicyAloneDoesNotReachAnotherAccountsTableWithoutAResourcePolicy() {
        String table = "no-policy-" + UUID.randomUUID();
        DynamoDbClient owner = AwsTestClients.create(DynamoDbClient.builder(), OWNER, Region.US_EAST_1);
        cleanup.register(owner::close);
        String tableArn = owner.createTable(b -> b.tableName(table)
                        .keySchema(k -> k.attributeName("pk").keyType(KeyType.HASH))
                        .attributeDefinitions(a -> a.attributeName("pk").attributeType(ScalarAttributeType.S))
                        .billingMode(BillingMode.PAY_PER_REQUEST))
                .tableDescription().tableArn();
        cleanup.register(() -> owner.deleteTable(b -> b.tableName(table)));
        String name = "identity-only-" + UUID.randomUUID();
        EnforcementFixtures.UserCredentials keys = EnforcementFixtures.createUser(
                cleanup, RestAssured.port, auth(CALLER, "iam"), name);
        EnforcementFixtures.putUserPolicy(RestAssured.port, auth(CALLER, "iam"), name, "table", """
                {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "dynamodb:*",
                 "Resource": "%s"}]}
                """.formatted(tableArn));

        try (DynamoDbClient caller = client(keys)) {
            DynamoDbException denied = assertThrows(DynamoDbException.class, () -> caller.putItem(
                    b -> b.tableName(tableArn).item(Map.of("pk", AttributeValue.fromS(CALLER + "#a")))));
            assertEquals("AccessDeniedException", denied.awsErrorDetails().errorCode());
        }
        assertEquals(0, owner.scan(b -> b.tableName(table)).count());
    }

    private DynamoDbClient client(EnforcementFixtures.UserCredentials credentials) {
        return AwsTestClients.create(DynamoDbClient.builder(), credentials.accessKeyId(),
                credentials.secretAccessKey(), Region.US_EAST_1);
    }

    private static void assertDenied(String reason, Runnable call) {
        DynamoDbException denied = assertThrows(DynamoDbException.class, call::run);
        assertEquals("AccessDeniedException", denied.awsErrorDetails().errorCode());
        assertTrue(denied.awsErrorDetails().errorMessage().endsWith(reason), denied.awsErrorDetails().errorMessage());
    }
}
