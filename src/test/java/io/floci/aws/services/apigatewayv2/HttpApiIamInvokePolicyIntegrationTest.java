package io.floci.aws.services.apigatewayv2;

import com.sun.net.httpserver.HttpServer;
import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.EnforcementFixtures.SignedSession;
import io.floci.aws.testing.IamEnforcementProfile;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testutil.ExecuteApiRequestSigner;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.RestAssured;
import io.restassured.http.ContentType;
import io.restassured.response.ValidatableResponse;
import io.restassured.specification.RequestSpecification;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * An HTTP API's {@code AWS_IAM} route with IAM enforcement on: the signing caller needs {@code execute-api:Invoke} on
 * the route's ARN from its own policies, an HTTP API holding no resource policy, so a caller of another account is
 * refused whatever its own policies say. A refused call answers 403 {@code Forbidden} before the integration runs.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
class HttpApiIamInvokePolicyIntegrationTest {

    private static final String ACCOUNT = "613355557777";
    private static final String OTHER_ACCOUNT = "624466668888";
    private static final String REGION = "us-east-1";
    private static final String STAGE = "test";
    private static final String SESSION = "invoke-session";

    private static HttpServer backend;
    private static final AtomicInteger backendHits = new AtomicInteger();

    @RegisterExtension
    final PartitionCleanup cleanup = new PartitionCleanup();

    private String apiId;

    @BeforeAll
    static void startBackend() throws Exception {
        backend = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        backend.createContext("/", exchange -> {
            backendHits.incrementAndGet();
            byte[] body = "reached".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        backend.start();
    }

    @AfterAll
    static void stopBackend() {
        backend.stop(0);
    }

    @AfterEach
    void deleteApi() {
        if (apiId != null) {
            apiGateway().delete("/v2/apis/" + apiId);
        }
    }

    @Test
    void theCallersOwnPoliciesDecideTheIamRoute() throws Exception {
        apiId = api();
        String routeArn = "arn:aws:execute-api:" + REGION + ":" + ACCOUNT + ":" + apiId + "/*/GET/iam";
        String allowed = role(ACCOUNT, "invoke-allowed", invoke("Allow", routeArn));
        String noGrant = role(ACCOUNT, "invoke-none", """
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:GetCallerIdentity",
                 "Resource":"*"}]}""");
        String otherRoute = role(ACCOUNT, "invoke-other-route", invoke("Allow",
                "arn:aws:execute-api:" + REGION + ":" + ACCOUNT + ":" + apiId + "/*/GET/open"));
        String denied = role(ACCOUNT, "invoke-denied", """
                {"Version":"2012-10-17","Statement":[
                  {"Effect":"Allow","Action":"execute-api:Invoke","Resource":"*"},
                  {"Effect":"Deny","Action":"execute-api:Invoke","Resource":"%s"}]}""".formatted(routeArn));
        String otherAccount = role(OTHER_ACCOUNT, "invoke-other-account", invoke("Allow", "*"));

        backendHits.set(0);
        signedGet("iam", session(allowed)).statusCode(200).body(equalTo("reached"));
        assertEquals(1, backendHits.get());

        for (String refused : new String[] {noGrant, otherRoute, denied, otherAccount}) {
            signedGet("iam", session(refused)).statusCode(403).body("message", equalTo("Forbidden"));
        }
        assertEquals(1, backendHits.get(), "a refused call must not reach the integration");

        given().when().get(path("open")).then().statusCode(200);
        assertEquals(2, backendHits.get());
    }

    /** A deployed HTTP API: {@code GET /iam} under AWS_IAM and {@code GET /open} under NONE, both to the backend. */
    private String api() {
        String id = apiGateway().body("{\"name\":\"invoke-policy-" + UUID.randomUUID().toString().substring(0, 8)
                + "\",\"protocolType\":\"HTTP\"}").post("/v2/apis").then().statusCode(201).extract().path("apiId");
        apiGateway().body("{\"stageName\":\"" + STAGE + "\"}").post("/v2/apis/" + id + "/stages")
                .then().statusCode(201);
        String integrationId = apiGateway().body("""
                        {"integrationType":"HTTP_PROXY","integrationUri":"http://127.0.0.1:%d",
                         "payloadFormatVersion":"1.0"}""".formatted(backend.getAddress().getPort()))
                .post("/v2/apis/" + id + "/integrations").then().statusCode(201).extract().path("integrationId");
        for (String route : new String[] {
                "{\"routeKey\":\"GET /iam\",\"authorizationType\":\"AWS_IAM\",\"target\":\"integrations/%s\"}",
                "{\"routeKey\":\"GET /open\",\"target\":\"integrations/%s\"}"}) {
            apiGateway().body(route.formatted(integrationId)).post("/v2/apis/" + id + "/routes")
                    .then().statusCode(201);
        }
        return id;
    }

    private static String invoke(String effect, String resource) {
        return """
                {"Version":"2012-10-17","Statement":[{"Effect":"%s","Action":"execute-api:Invoke",
                 "Resource":"%s"}]}""".formatted(effect, resource);
    }

    private String role(String account, String name, String policy) {
        return EnforcementFixtures.createRole(cleanup, RestAssured.port, account, "/",
                name + "-" + UUID.randomUUID().toString().substring(0, 8), policy);
    }

    private static SignedSession session(String roleArn) {
        return EnforcementFixtures.assumeRoleForSigning(RestAssured.port, AwsArnUtils.parse(roleArn).accountId(),
                roleArn, SESSION);
    }

    private ValidatableResponse signedGet(String route, SignedSession session) throws Exception {
        String path = path(route);
        Map<String, String> headers = new LinkedHashMap<>(ExecuteApiRequestSigner.signedHeaders("GET", path,
                Map.of(), "localhost:" + RestAssured.port, null, session.accessKeyId(), session.secretAccessKey(),
                REGION, Instant.now()));
        headers.put("X-Amz-Security-Token", session.sessionToken());
        return given().headers(headers).when().get(path).then();
    }

    private String path(String route) {
        return "/execute-api/" + apiId + "/" + STAGE + "/" + route;
    }

    private static RequestSpecification apiGateway() {
        return given().header("Authorization", auth(ACCOUNT, REGION, "apigateway")).contentType(ContentType.JSON);
    }
}
