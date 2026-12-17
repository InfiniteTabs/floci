package io.floci.aws.services.dynamodb;

import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.core.common.AwsException;
import io.floci.aws.core.common.StoredResourceArns;
import io.floci.aws.services.dynamodb.backend.DynamoDbTableAccess;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * What IAM asks DynamoDB of the resources a request names: the tags of the table an ARN names, or of the table whose
 * index it names, from the selected backend, the verb, table and index of a PartiQL statement, as execution
 * parses it, and the stream a shard iterator reads.
 */
@ApplicationScoped
public class DynamoDbStoredResourceArns implements StoredResourceArns {

    /**
     * What IAM reads of a request checked apart from the tables the backend holds, as a state machine's task: the verb,
     * table and index of each PartiQL statement it carries, as execution parses them. DynamoDB mints no id into an ARN
     * a request names by its name, so it finds nothing this class would.
     */
    public static final StoredResourceArns STATEMENTS = new StoredResourceArns() {
        @Override
        public String namespace() {
            return "dynamodb";
        }

        @Override
        public Optional<String> find(String type, List<String> names, String region) {
            return Optional.empty();
        }

        @Override
        public Optional<Statement> statement(String statement) {
            return parsed(statement);
        }
    };

    private final DynamoDbTableAccess tables;
    private final DynamoDbStreamService streams;
    private final DynamoDbService dynamoDb;

    @Inject
    public DynamoDbStoredResourceArns(DynamoDbTableAccess tables, DynamoDbStreamService streams,
                                      DynamoDbService dynamoDb) {
        this.tables = tables;
        this.streams = streams;
        this.dynamoDb = dynamoDb;
    }

    /**
     * A table another account holds with a resource policy, or one of its indexes: an item call naming it by ARN
     * acts on that account's table, never on the caller's table of that name, so it is checked on that ARN alone, by
     * the table's policy beside the caller's identity policy, as AWS checks it. A table with no policy grants no other
     * account anything, so it is checked as before, on the caller's table of that name too.
     */
    @Override
    public boolean reachedInItsAccount(String arn, String accountId) {
        if (!AwsArnUtils.isArnFor(arn, "dynamodb", "table")) {
            return false;
        }
        AwsArnUtils.Arn parsed = AwsArnUtils.parse(arn);
        String resource = parsed.resourceAfterType();
        int slash = resource.indexOf('/');
        if (parsed.accountId().isEmpty() || parsed.accountId().equals(accountId) || parsed.region().isEmpty()
                || slash >= 0 && !resource.startsWith(resource.substring(0, slash) + "/index/")) {
            return false;
        }
        try {
            return dynamoDb.storedResourcePolicy(arn).filter(policy -> !policy.isBlank()).isPresent();
        } catch (AwsException ignored) {
            // An ARN DynamoDB would refuse names no table.
            return false;
        }
    }

    @Override
    public String namespace() {
        return "dynamodb";
    }

    /** DynamoDB mints no id into an ARN a request names by its name, so there is nothing to find. */
    @Override
    public Optional<String> find(String type, List<String> names, String region) {
        return Optional.empty();
    }

    /** The stream a {@code ShardIterator} reads. */
    @Override
    public List<String> through(String member, String value, String region) {
        if (!"ShardIterator".equals(member)) {
            return List.of();
        }
        try {
            return List.of(streams.streamArnOf(value));
        } catch (AwsException ignored) {
            // GetRecords refuses a malformed iterator itself, after the check.
            return List.of();
        }
    }

    @Override
    public Map<String, String> storedTags(String arn) {
        return tables.storedTags(arn);
    }

    /** A PartiQL statement's verb and the table and index it names, as execution parses it. */
    @Override
    public Optional<Statement> statement(String statement) {
        return parsed(statement);
    }

    private static Optional<Statement> parsed(String statement) {
        return DynamoDbPartiQLParser.target(statement)
                .map(target -> new Statement(target.verb(), target.index() == null
                        ? Map.of("table", target.table()) : Map.of("table", target.table(), "index", target.index())));
    }
}
