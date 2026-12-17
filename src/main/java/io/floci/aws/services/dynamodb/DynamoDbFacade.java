package io.floci.aws.services.dynamodb;

import io.floci.aws.core.common.RegionResolver;
import io.floci.aws.core.resource.ExplorerResource;
import io.floci.aws.core.resource.ResourceProvider;
import io.floci.aws.core.resource.SupportedResourceType;
import io.floci.aws.services.dynamodb.backend.DynamoDbItemAccess;
import io.floci.aws.services.dynamodb.backend.DynamoDbOperations.Scope;
import io.floci.aws.services.dynamodb.backend.DynamoDbTableAccess;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import java.util.List;
import java.util.Set;

/**
 * The injection boundary for Java consumers of DynamoDB: CloudFormation, IoT, Step Functions
 * optimized integrations, the IAM condition context, the Redshift zero-ETL backfill and Resource
 * Explorer. It hands out the selected backend capabilities and never touches native storage itself.
 */
@ApplicationScoped
public class DynamoDbFacade implements ResourceProvider {

    private final DynamoDbItemAccess items;
    private final DynamoDbTableAccess tables;
    private final RegionResolver regionResolver;

    @Inject
    public DynamoDbFacade(DynamoDbItemAccess items, DynamoDbTableAccess tables, RegionResolver regionResolver) {
        this.items = items;
        this.tables = tables;
        this.regionResolver = regionResolver;
    }

    /** The ambient request account in {@code region}. */
    public Scope scope(String region) {
        return new Scope(regionResolver.getAccountId(), region);
    }

    /**
     * The scope of the table {@code tableName} names in {@code region}: the account a table ARN names, which may be
     * another account whose resource policy grants the caller, or the ambient request account for a plain name.
     */
    public Scope tableScope(String tableName, String region) {
        String caller = regionResolver.getAccountId();
        String owner = DynamoDbTableNames.soleOtherAccount(List.of(tableName), caller);
        return new Scope(owner != null ? owner : caller, region);
    }

    public DynamoDbItemAccess items() {
        return items;
    }

    public DynamoDbTableAccess tables() {
        return tables;
    }

    @Override
    public List<ExplorerResource> getResources() {
        return tables.resources(regionResolver.getAccountId());
    }

    @Override
    public Set<SupportedResourceType> getSupportedResourceTypes() {
        return Set.of(new SupportedResourceType("dynamodb:table", "dynamodb", true));
    }
}
