package io.floci.aws.services.dynamodb;

import io.floci.aws.config.EmulatorConfig;
import io.floci.aws.core.common.JsonNodes;
import io.floci.aws.core.common.RegionResolver;
import io.floci.aws.services.dynamodb.backend.DynamoDbOperations;
import io.floci.aws.services.dynamodb.backend.DynamoDbOperations.Api;
import io.floci.aws.services.dynamodb.backend.DynamoDbOperations.Call;
import io.floci.aws.services.dynamodb.backend.DynamoDbOperations.Reply;
import io.floci.aws.services.dynamodb.backend.DynamoDbOperations.Scope;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.core.Response;
import tools.jackson.databind.JsonNode;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BooleanSupplier;

/**
 * The public DynamoDB entry point used by the JSON and CBOR controllers, API Gateway AWS
 * integrations, AppSync and Step Functions. It resolves the caller's account and region and
 * dispatches through the selected backend. CRC32, JSON 1.0 and CBOR conversion stay in the controllers.
 */
@ApplicationScoped
public class DynamoDbJsonHandler {

    private static final Set<String> CALLS_REFUSING_ANOTHER_ACCOUNT_FIRST = Set.of("CreateTable", "DeleteTable",
            "DescribeTable", "UpdateTable", "DescribeTimeToLive", "UpdateTimeToLive", "DescribeContinuousBackups",
            "UpdateContinuousBackups", "DescribeContributorInsights", "UpdateContributorInsights",
            "ListContributorInsights", "CreateBackup", "ListBackups", "DescribeKinesisStreamingDestination",
            "EnableKinesisStreamingDestination", "DisableKinesisStreamingDestination",
            "UpdateKinesisStreamingDestination");

    /**
     * The calls a table's resource-based policy can grant another account, which act on that account's table when
     * the request names it by ARN: the item and query calls. The table's management calls stay with its owner.
     */
    private static final Set<String> CALLS_REACHING_ANOTHER_ACCOUNT = Set.of("GetItem", "PutItem", "UpdateItem",
            "DeleteItem", "Query", "Scan", "BatchGetItem", "BatchWriteItem", "TransactGetItems",
            "TransactWriteItems");

    private static final List<String> TRANSACT_ITEM_KINDS = List.of("Get", "Put", "Update", "Delete",
            "ConditionCheck");

    private final DynamoDbOperations operations;
    private final RegionResolver regionResolver;
    private final BooleanSupplier iamEnforced;

    @Inject
    public DynamoDbJsonHandler(DynamoDbOperations operations, RegionResolver regionResolver, EmulatorConfig config) {
        this(operations, regionResolver, () -> config.services().iam().enforcementEnabled());
    }

    public DynamoDbJsonHandler(DynamoDbOperations operations, RegionResolver regionResolver) {
        this(operations, regionResolver, () -> false);
    }

    DynamoDbJsonHandler(DynamoDbOperations operations, RegionResolver regionResolver, BooleanSupplier iamEnforced) {
        this.operations = operations;
        this.regionResolver = regionResolver;
        this.iamEnforced = iamEnforced;
    }

    /**
     * Handles a DynamoDB API request the server received, which {@code IamEnforcementFilter} has checked on every
     * table it names. With IAM enforcement on, an item call that names only tables of one other account by ARN acts
     * on that account's tables, as AWS does once the tables' resource policy and the caller's identity policy both
     * allow it: the filter has already refused the call if either does not. With enforcement off nothing was
     * checked, so another account's table stays out of reach, as {@link #handle} keeps it.
     */
    public Response handleApiRequest(String action, JsonNode request, String region) throws Exception {
        Scope scope = scope(region);
        String owner = CALLS_REACHING_ANOTHER_ACCOUNT.contains(action) && request != null && iamEnforced.getAsBoolean()
                ? DynamoDbTableNames.soleOtherAccount(tableNames(action, request), scope.accountId())
                : null;
        return handle(action, request, owner == null ? scope : new Scope(owner, scope.region()));
    }

    public Response handle(String action, JsonNode request, String region) throws Exception {
        return handle(action, request, scope(region));
    }

    private Scope scope(String region) {
        return new Scope(regionResolver.getAccountId(), region != null ? region : regionResolver.getDefaultRegion());
    }

    /** The tables an item call names, by name or ARN, in its {@code TableName}, its RequestItems or its items. */
    private static List<String> tableNames(String action, JsonNode request) {
        List<String> names = new ArrayList<>();
        if (action.startsWith("Batch")) {
            names.addAll(request.path("RequestItems").propertyNames());
        } else if (action.startsWith("Transact")) {
            for (JsonNode item : request.path("TransactItems")) {
                for (String kind : TRANSACT_ITEM_KINDS) {
                    String name = JsonNodes.asText(item.path(kind).path("TableName"), null);
                    if (name != null) {
                        names.add(name);
                    }
                }
            }
        } else {
            names.add(JsonNodes.asText(request.path("TableName"), null));
        }
        return names;
    }

    private Response handle(String action, JsonNode request, Scope scope) throws Exception {
        if (CALLS_REFUSING_ANOTHER_ACCOUNT_FIRST.contains(action) && request != null) {
            DynamoDbTableNames.requireTableCallArn(JsonNodes.asText(request.path("TableName"), null),
                    scope.region(), regionResolver.partitionForRegion(scope.region()), scope.accountId());
        }
        if ("BatchWriteItem".equals(action) && request != null) {
            Collection<String> tables = request.path("RequestItems").propertyNames();
            DynamoDbTableNames.requireOneAccount(tables, scope.accountId());
            for (String table : tables) {
                DynamoDbTableNames.requireCallerAccount(table, scope.accountId());
            }
        }
        return toResponse(operations.execute(new Call(scope, Api.DYNAMODB, action, request)));
    }

    public Response handleLegacy(String action, JsonNode request, String region) throws Exception {
        Scope scope = scope(region);
        return toResponse(new DynamoDbLegacyProtocol(operations, scope).execute(action, request));
    }

    static Response toResponse(Reply reply) {
        Response.ResponseBuilder builder = Response.status(reply.status()).entity(reply.body());
        for (Map.Entry<String, List<String>> header : reply.headers().entrySet()) {
            for (String value : header.getValue()) {
                builder.header(header.getKey(), value);
            }
        }
        return builder.build();
    }
}
