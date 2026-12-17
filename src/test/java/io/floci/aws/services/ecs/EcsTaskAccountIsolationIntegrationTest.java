package io.floci.aws.services.ecs;

import io.floci.aws.testing.AwsTestClients;
import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.ec2.Ec2Client;
import software.amazon.awssdk.services.ecs.EcsClient;
import software.amazon.awssdk.services.ecs.model.Compatibility;
import software.amazon.awssdk.services.ecs.model.DescribeTasksResponse;
import software.amazon.awssdk.services.ecs.model.EcsException;
import software.amazon.awssdk.services.ecs.model.LaunchType;
import software.amazon.awssdk.services.ecs.model.NetworkMode;

import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * A task belongs to the account and Region that ran it: another account naming it, by ARN or by id, in a cluster of
 * the same name finds no task, as ECS answers it (mock mode, no Docker).
 */
@QuarkusTest
class EcsTaskAccountIsolationIntegrationTest {

    private static final String OWNER = "111111111111";
    private static final String OTHER = "222222222222";

    @Test
    void anotherAccountsTaskIsNeitherDescribedListedNorStopped() {
        String cluster = "isolation-" + UUID.randomUUID();
        try (EcsClient owner = AwsTestClients.create(EcsClient.builder(), OWNER, Region.US_EAST_1);
             EcsClient other = AwsTestClients.create(EcsClient.builder(), OTHER, Region.US_EAST_1);
             Ec2Client ec2 = AwsTestClients.create(Ec2Client.builder(), OWNER, Region.US_EAST_1)) {
            for (EcsClient client : List.of(owner, other)) {
                client.createCluster(b -> b.clusterName(cluster));
                client.registerTaskDefinition(b -> b.family(cluster).networkMode(NetworkMode.AWSVPC)
                        .requiresCompatibilities(Compatibility.FARGATE).cpu("256").memory("512")
                        .containerDefinitions(c -> c.name("app").image("alpine").essential(true)));
            }
            String subnet = ec2.describeSubnets().subnets().getFirst().subnetId();
            String taskArn = owner.runTask(b -> b.cluster(cluster).taskDefinition(cluster)
                    .launchType(LaunchType.FARGATE)
                    .networkConfiguration(n -> n.awsvpcConfiguration(a -> a.subnets(subnet))))
                    .tasks().getFirst().taskArn();
            String taskId = taskArn.substring(taskArn.lastIndexOf('/') + 1);

            for (String ref : List.of(taskArn, taskId)) {
                DescribeTasksResponse described = other.describeTasks(b -> b.cluster(cluster).tasks(ref));
                assertTrue(described.tasks().isEmpty(), ref);
                assertEquals("MISSING", described.failures().getFirst().reason(), ref);
            }
            assertFalse(other.listTasks(b -> b.cluster(cluster)).taskArns().contains(taskArn));
            assertFalse(other.listTasks(b -> { }).taskArns().contains(taskArn));
            EcsException refused = assertThrows(EcsException.class,
                    () -> other.stopTask(b -> b.cluster(cluster).task(taskArn)));
            assertEquals("InvalidParameterException", refused.awsErrorDetails().errorCode());

            assertEquals(taskArn, owner.describeTasks(b -> b.cluster(cluster).tasks(taskId))
                    .tasks().getFirst().taskArn());
            assertTrue(owner.listTasks(b -> { }).taskArns().contains(taskArn));
            assertEquals(taskArn, owner.stopTask(b -> b.cluster(cluster).task(taskId)).task().taskArn());
        }
    }
}
