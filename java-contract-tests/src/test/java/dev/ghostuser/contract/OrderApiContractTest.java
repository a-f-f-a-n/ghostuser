package dev.ghostuser.contract;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.HashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/**
 * GhostUser JUnit 5 OpenAPI Contract & Security Boundary Test Suite.
 * Connects to GHOSTUSER_TARGET_URL when provided (e.g., live demo-target container),
 * or boots an embedded JDK contract fixture when run standalone in unit CI.
 */
public class OrderApiContractTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final HttpClient CLIENT = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .build();
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(10);
    private static final Set<String> VALID_CURRENCIES = Set.of("CAD", "USD", "EUR");
    private static final Set<String> VALID_STATUSES = Set.of("PENDING", "APPROVED", "SETTLED", "CANCELLED");
    private static final Set<String> ORDER_REQUIRED_FIELDS = Set.of(
            "id", "tenant_id", "title", "amount_cents", "currency", "status",
            "notes", "scheduled_at", "version", "created_at", "updated_at"
    );

    private static HttpServer embeddedServer;
    private static String baseUrl;

    private static String apiLoginPath = "/api/auth/login";
    private static String apiOrdersPath = "/api/orders";
    private static String apiTransfersPath = "/api/transfers";
    private static String openapiPath = "/openapi.json";
    private static String authEmail = "alice@acme.test";
    private static String authPassword = "Password123!";
    private static String crossTenantOrderId = "ord-globex-1";
    private static String defaultCurrency = "CAD";

    @BeforeAll
    static void setupTarget() throws IOException {
        loadTargetProfileOverrides();
        String envUrl = System.getenv("GHOSTUSER_TARGET_URL");
        if (envUrl != null && !envUrl.isBlank()) {
            baseUrl = envUrl.replaceAll("/+$", "");
            return;
        }
        embeddedServer = startEmbeddedFixture();
        baseUrl = "http://127.0.0.1:" + embeddedServer.getAddress().getPort();
    }

    private static void loadTargetProfileOverrides() throws IOException {
        String profilePath = System.getenv("GHOSTUSER_TARGET_PROFILE");
        if (profilePath == null || profilePath.isBlank()) {
            return;
        }
        Path p = Path.of(profilePath.trim());
        if (!Files.exists(p)) {
            return;
        }
        JsonNode root = MAPPER.readTree(Files.readString(p, StandardCharsets.UTF_8));
        JsonNode routes = root.path("routes");
        if (routes.hasNonNull("apiLogin")) apiLoginPath = routes.get("apiLogin").asText(apiLoginPath);
        if (routes.hasNonNull("apiOrders")) apiOrdersPath = routes.get("apiOrders").asText(apiOrdersPath);
        if (routes.hasNonNull("apiTransfers")) apiTransfersPath = routes.get("apiTransfers").asText(apiTransfersPath);
        if (routes.hasNonNull("openapi")) openapiPath = routes.get("openapi").asText(openapiPath);

        JsonNode auth = root.path("auth");
        if (auth.hasNonNull("email")) authEmail = auth.get("email").asText(authEmail);
        if (auth.hasNonNull("password")) authPassword = auth.get("password").asText(authPassword);

        JsonNode idor = root.path("idor");
        if (idor.hasNonNull("crossTenantOrderId")) {
            crossTenantOrderId = idor.get("crossTenantOrderId").asText(crossTenantOrderId);
        }

        JsonNode locale = root.path("locale");
        if (locale.hasNonNull("currency")) defaultCurrency = locale.get("currency").asText(defaultCurrency);
    }

    @AfterAll
    static void teardown() {
        if (embeddedServer != null) {
            embeddedServer.stop(0);
        }
    }

    private static HttpRequest.Builder reqBuilder(String path) {
        return HttpRequest.newBuilder(URI.create(baseUrl + path)).timeout(REQUEST_TIMEOUT);
    }

    @Test
    void openApiSpecExposesStatefulLinksAndValidSchemas() throws Exception {
        HttpRequest req = reqBuilder(openapiPath).GET().build();
        HttpResponse<String> resp = CLIENT.send(req, HttpResponse.BodyHandlers.ofString());
        assertEquals(200, resp.statusCode(), "GET " + openapiPath + " must succeed");

        JsonNode spec = MAPPER.readTree(resp.body());
        assertEquals("3.0.3", spec.path("openapi").asText());
        JsonNode createLinks = spec.path("paths").path(apiOrdersPath).path("post")
                .path("responses").path("201").path("links");
        assertTrue(createLinks.has("GetCreatedOrder"), "OpenAPI 201 response must declare GetCreatedOrder link");
        assertTrue(createLinks.has("PatchCreatedOrder"), "OpenAPI 201 response must declare PatchCreatedOrder link");
        assertTrue(createLinks.has("DeleteCreatedOrder"), "OpenAPI 201 response must declare DeleteCreatedOrder link");

        Set<String> requiredSet = new HashSet<>();
        spec.path("components").path("schemas").path("Order").path("required")
                .forEach(node -> requiredSet.add(node.asText()));
        assertTrue(requiredSet.containsAll(ORDER_REQUIRED_FIELDS),
                "Order schema must require all core fields: " + ORDER_REQUIRED_FIELDS + ", got " + requiredSet);

        JsonNode idemProp = spec.path("components").path("schemas").path("Transfer")
                .path("properties").path("idempotency_key");
        assertTrue(idemProp.isObject(), "Transfer schema must define idempotency_key property");
        assertEquals("string", idemProp.path("type").asText(),
                "Transfer.idempotency_key must use OpenAPI 3.0.3 string type");
        assertTrue(idemProp.path("nullable").asBoolean(false),
                "Transfer.idempotency_key must set nullable: true for OpenAPI 3.0.3 compliance");
    }

    @Test
    void enforcesAuthPropagatesTraceparentAndRejectsCrossTenantIdor() throws Exception {
        String traceId = "4bf92f3577b34da6a3ce929d0e0e4736";
        String traceparent = "00-" + traceId + "-00f067aa0ba902b7-01";

        HttpResponse<String> unauth = CLIENT.send(
                reqBuilder(apiOrdersPath)
                        .header("traceparent", traceparent)
                        .GET()
                        .build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertEquals(401, unauth.statusCode(), "Unauthenticated GET " + apiOrdersPath + " must return 401");
        String echoedTrace = unauth.headers().firstValue("x-trace-id").orElse("");
        assertEquals(traceId, echoedTrace, "Target must propagate W3C traceparent into X-Trace-Id");

        String token = loginAsAlice(traceparent);
        HttpResponse<String> idorGet = CLIENT.send(
                reqBuilder(apiOrdersPath + "/" + crossTenantOrderId)
                        .header("Authorization", "Bearer " + token)
                        .header("traceparent", traceparent)
                        .GET()
                        .build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertTrue(idorGet.statusCode() == 403 || idorGet.statusCode() == 404,
                "Cross-tenant GET " + crossTenantOrderId + " must return 403 or 404, got " + idorGet.statusCode());

        HttpResponse<String> idorPatch = CLIENT.send(
                reqBuilder(apiOrdersPath + "/" + crossTenantOrderId)
                        .header("Authorization", "Bearer " + token)
                        .header("Content-Type", "application/json")
                        .header("traceparent", traceparent)
                        .method("PATCH", HttpRequest.BodyPublishers.ofString("{\"notes\":\"cross-tenant\"}"))
                        .build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertTrue(idorPatch.statusCode() == 403 || idorPatch.statusCode() == 404,
                "Cross-tenant PATCH " + crossTenantOrderId + " must return 403 or 404, got " + idorPatch.statusCode());
    }

    @Test
    void statefulOrderLifecycleMatchesStrictContractAndOptimisticLocking() throws Exception {
        String traceparent = "00-11112222333344445555666677778888-9999aaaabbbbcccc-01";
        String token = loginAsAlice(traceparent);

        String createBody = MAPPER.writeValueAsString(Map.of(
                "title", "JUnit5 Contract Verification Order",
                "amount_cents", 8750,
                "currency", defaultCurrency,
                "notes", "Strict Java contract probe"
        ));
        HttpResponse<String> created = CLIENT.send(
                reqBuilder(apiOrdersPath)
                        .header("Authorization", "Bearer " + token)
                        .header("Content-Type", "application/json")
                        .header("traceparent", traceparent)
                        .POST(HttpRequest.BodyPublishers.ofString(createBody))
                        .build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertEquals(201, created.statusCode());
        JsonNode orderNode = MAPPER.readTree(created.body());
        assertValidOrderContract(orderNode);
        String orderId = orderNode.get("id").asText();
        int initialVersion = orderNode.get("version").asInt();

        try {
            HttpResponse<String> fetched = CLIENT.send(
                    reqBuilder(apiOrdersPath + "/" + orderId)
                            .header("Authorization", "Bearer " + token)
                            .GET()
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, fetched.statusCode());
            assertValidOrderContract(MAPPER.readTree(fetched.body()));

            String patchPayload = MAPPER.writeValueAsString(Map.of(
                    "status", "APPROVED",
                    "version", initialVersion
            ));
            HttpResponse<String> patched = CLIENT.send(
                    reqBuilder(apiOrdersPath + "/" + orderId)
                            .header("Authorization", "Bearer " + token)
                            .header("Content-Type", "application/json")
                            .method("PATCH", HttpRequest.BodyPublishers.ofString(patchPayload))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, patched.statusCode());
            JsonNode patchedNode = MAPPER.readTree(patched.body());
            assertValidOrderContract(patchedNode);
            assertEquals(initialVersion + 1, patchedNode.get("version").asInt(),
                    "PATCH must increment optimistic lock version");

            HttpResponse<String> stalePatch = CLIENT.send(
                    reqBuilder(apiOrdersPath + "/" + orderId)
                            .header("Authorization", "Bearer " + token)
                            .header("Content-Type", "application/json")
                            .method("PATCH", HttpRequest.BodyPublishers.ofString(
                                    MAPPER.writeValueAsString(Map.of("status", "SETTLED", "version", initialVersion))))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(409, stalePatch.statusCode(), "Stale optimistic lock version must return 409 Conflict");

            HttpResponse<String> deleted = CLIENT.send(
                    reqBuilder(apiOrdersPath + "/" + orderId)
                            .header("Authorization", "Bearer " + token)
                            .DELETE()
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertTrue(deleted.statusCode() == 200 || deleted.statusCode() == 204);

            HttpResponse<String> afterDelete = CLIENT.send(
                    reqBuilder(apiOrdersPath + "/" + orderId)
                            .header("Authorization", "Bearer " + token)
                            .GET()
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(404, afterDelete.statusCode());
            orderId = null;
        } finally {
            if (orderId != null) {
                CLIENT.send(
                        reqBuilder(apiOrdersPath + "/" + orderId)
                                .header("Authorization", "Bearer " + token)
                                .DELETE()
                                .build(),
                        HttpResponse.BodyHandlers.discarding()
                );
            }
        }
    }

    @Test
    void idempotencyKeyTransferReplayAndConflictContract() throws Exception {
        String token = loginAsAlice("00-aaaa2222333344445555666677778888-1111aaaabbbbcccc-01");
        String idemKey = "junit5-idem-" + System.nanoTime();
        String payload = MAPPER.writeValueAsString(Map.of(
                "recipient", "JUnit Clearing House",
                "amount_cents", 500,
                "currency", defaultCurrency
        ));

        HttpResponse<String> first = CLIENT.send(
                reqBuilder(apiTransfersPath)
                        .header("Authorization", "Bearer " + token)
                        .header("Idempotency-Key", idemKey)
                        .header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(payload))
                        .build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertEquals(201, first.statusCode());
        JsonNode firstJson = MAPPER.readTree(first.body());
        assertValidTransferContract(firstJson);

        HttpResponse<String> replay = CLIENT.send(
                reqBuilder(apiTransfersPath)
                        .header("Authorization", "Bearer " + token)
                        .header("Idempotency-Key", idemKey)
                        .header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(payload))
                        .build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertEquals(200, replay.statusCode(), "Idempotency-Key replay must return 200");
        JsonNode replayJson = MAPPER.readTree(replay.body());
        assertValidTransferContract(replayJson);
        assertEquals(firstJson.get("id").asText(), replayJson.get("id").asText());
        assertEquals(firstJson.get("balance_after_cents").asInt(), replayJson.get("balance_after_cents").asInt());

        String conflictingPayload = MAPPER.writeValueAsString(Map.of(
                "recipient", "JUnit Clearing House",
                "amount_cents", 999,
                "currency", defaultCurrency
        ));
        HttpResponse<String> conflict = CLIENT.send(
                reqBuilder(apiTransfersPath)
                        .header("Authorization", "Bearer " + token)
                        .header("Idempotency-Key", idemKey)
                        .header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(conflictingPayload))
                        .build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertEquals(409, conflict.statusCode(),
                "Reusing Idempotency-Key with mismatched payload must return 409 Conflict");
    }

    private static void assertValidOrderContract(JsonNode node) {
        assertTrue(node.hasNonNull("id") && node.get("id").isTextual());
        assertTrue(node.hasNonNull("tenant_id") && node.get("tenant_id").isTextual());
        assertTrue(node.hasNonNull("title") && node.get("title").isTextual());
        assertTrue(node.has("amount_cents") && node.get("amount_cents").isIntegralNumber(),
                "amount_cents must be an integer (schema drift check)");
        assertTrue(node.hasNonNull("currency") && VALID_CURRENCIES.contains(node.get("currency").asText()),
                "currency must be one of CAD/USD/EUR");
        assertTrue(node.hasNonNull("status") && VALID_STATUSES.contains(node.get("status").asText()),
                "status must be a valid OrderStatus enum");
        assertTrue(node.has("notes") && node.get("notes").isTextual());
        assertTrue(node.hasNonNull("scheduled_at") && node.get("scheduled_at").isTextual());
        assertTrue(node.has("version") && node.get("version").isIntegralNumber());
        assertTrue(node.hasNonNull("created_at") && node.get("created_at").isTextual());
        assertTrue(node.hasNonNull("updated_at") && node.get("updated_at").isTextual());
    }

    private static void assertValidTransferContract(JsonNode node) {
        assertTrue(node.hasNonNull("id") && node.get("id").isTextual());
        assertTrue(node.hasNonNull("tenant_id") && node.get("tenant_id").isTextual());
        assertTrue(node.hasNonNull("from_user_id") && node.get("from_user_id").isTextual());
        assertTrue(node.hasNonNull("recipient") && node.get("recipient").isTextual());
        assertTrue(node.has("amount_cents") && node.get("amount_cents").isIntegralNumber());
        assertTrue(node.hasNonNull("currency") && VALID_CURRENCIES.contains(node.get("currency").asText()));
        assertTrue(node.has("memo") && node.get("memo").isTextual());
        assertEquals("COMPLETED", node.path("status").asText());
        assertTrue(node.has("balance_after_cents") && node.get("balance_after_cents").isIntegralNumber());
        assertTrue(node.hasNonNull("created_at") && node.get("created_at").isTextual());
    }

    private static String loginAsAlice(String traceparent) throws Exception {
        String body = MAPPER.writeValueAsString(Map.of("email", authEmail, "password", authPassword));
        HttpResponse<String> resp = CLIENT.send(
                reqBuilder(apiLoginPath)
                        .header("Content-Type", "application/json")
                        .header("traceparent", traceparent)
                        .POST(HttpRequest.BodyPublishers.ofString(body))
                        .build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertEquals(200, resp.statusCode());
        return MAPPER.readTree(resp.body()).get("token").asText();
    }

    private record StoredIdemEntry(String fingerprint, String jsonResponse) {}

    private static HttpServer startEmbeddedFixture() throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        Map<String, Map<String, Object>> orders = new ConcurrentHashMap<>();
        Map<String, Object> globex = new ConcurrentHashMap<>();
        globex.put("id", "ord-globex-1");
        globex.put("tenant_id", "globex");
        globex.put("title", "Secret");
        globex.put("amount_cents", 95000);
        globex.put("currency", "USD");
        globex.put("status", "APPROVED");
        globex.put("notes", "");
        globex.put("scheduled_at", "2026-12-10T10:00:00Z");
        globex.put("version", 1);
        globex.put("created_at", "2026-12-01T00:00:00Z");
        globex.put("updated_at", "2026-12-01T00:00:00Z");
        orders.put("ord-globex-1", globex);

        Map<String, StoredIdemEntry> idemStore = new ConcurrentHashMap<>();
        AtomicInteger balance = new AtomicInteger(250000);
        AtomicInteger seq = new AtomicInteger(100);

        server.createContext("/", ex -> {
            String tp = ex.getRequestHeaders().getFirst("traceparent");
            if (tp != null && tp.split("-").length == 4) {
                ex.getResponseHeaders().set("X-Trace-Id", tp.split("-")[1]);
            }
            String path = ex.getRequestURI().getPath();
            String method = ex.getRequestMethod();
            if ("/openapi.json".equals(path)) {
                sendJson(ex, 200, """
                        {
                          "openapi": "3.0.3",
                          "components": {
                            "schemas": {
                              "Order": {
                                "type": "object",
                                "required": ["id","tenant_id","title","amount_cents","currency","status","notes","scheduled_at","version","created_at","updated_at"]
                              },
                              "Transfer": {
                                "type": "object",
                                "properties": {
                                  "idempotency_key": {"type": "string", "nullable": true}
                                }
                              }
                            }
                          },
                          "paths": {
                            "/api/orders": {
                              "post": {
                                "responses": {
                                  "201": {
                                    "links": {
                                      "GetCreatedOrder": {"operationId": "getOrder"},
                                      "PatchCreatedOrder": {"operationId": "patchOrder"},
                                      "DeleteCreatedOrder": {"operationId": "deleteOrder"}
                                    }
                                  }
                                }
                              }
                            }
                          }
                        }""");
                return;
            }
            if ("/api/auth/login".equals(path) && "POST".equals(method)) {
                sendJson(ex, 200, "{\"token\":\"tok-alice\",\"csrf_token\":\"csrf\"}");
                return;
            }
            String auth = ex.getRequestHeaders().getFirst("Authorization");
            if (!"Bearer tok-alice".equals(auth)) {
                sendJson(ex, 401, "{\"error\":\"unauthorized\",\"message\":\"missing token\"}");
                return;
            }
            if ("/api/orders".equals(path) && "POST".equals(method)) {
                JsonNode body = MAPPER.readTree(ex.getRequestBody());
                String id = "ord-acme-" + seq.incrementAndGet();
                Map<String, Object> order = new ConcurrentHashMap<>();
                order.put("id", id);
                order.put("tenant_id", "acme");
                order.put("title", body.get("title").asText());
                order.put("amount_cents", body.get("amount_cents").asInt());
                order.put("currency", body.path("currency").asText("CAD"));
                order.put("status", "PENDING");
                order.put("notes", body.path("notes").asText(""));
                order.put("scheduled_at", body.path("scheduled_at").asText("2026-12-10T10:00:00Z"));
                order.put("version", 1);
                order.put("created_at", "2026-12-01T00:00:00Z");
                order.put("updated_at", "2026-12-01T00:00:00Z");
                orders.put(id, order);
                sendJson(ex, 201, MAPPER.writeValueAsString(order));
                return;
            }
            if (path.startsWith("/api/orders/")) {
                String id = path.substring("/api/orders/".length());
                Map<String, Object> order = orders.get(id);
                if (order == null) {
                    sendJson(ex, 404, "{\"error\":\"not_found\",\"message\":\"not found\"}");
                    return;
                }
                if (!"acme".equals(order.get("tenant_id"))) {
                    sendJson(ex, 403, "{\"error\":\"forbidden\",\"message\":\"cross-tenant denied\"}");
                    return;
                }
                if ("GET".equals(method)) {
                    sendJson(ex, 200, MAPPER.writeValueAsString(order));
                } else if ("PATCH".equals(method)) {
                    JsonNode patch = MAPPER.readTree(ex.getRequestBody());
                    int reqVer = patch.path("version").asInt(1);
                    int curVer = (int) order.get("version");
                    if (reqVer != curVer) {
                        sendJson(ex, 409, "{\"error\":\"conflict\",\"message\":\"version mismatch\"}");
                        return;
                    }
                    order.put("version", curVer + 1);
                    order.put("status", patch.path("status").asText("APPROVED"));
                    order.put("updated_at", "2026-12-01T00:01:00Z");
                    sendJson(ex, 200, MAPPER.writeValueAsString(order));
                } else if ("DELETE".equals(method)) {
                    orders.remove(id);
                    ex.sendResponseHeaders(204, -1);
                    ex.close();
                }
                return;
            }
            if ("/api/transfers".equals(path) && "POST".equals(method)) {
                String idem = ex.getRequestHeaders().getFirst("Idempotency-Key");
                JsonNode body = MAPPER.readTree(ex.getRequestBody());
                String recipient = body.path("recipient").asText();
                int amt = body.path("amount_cents").asInt();
                String currency = body.path("currency").asText("CAD");
                String fingerprint = recipient + "|" + amt + "|" + currency;

                if (idem != null && idemStore.containsKey(idem)) {
                    StoredIdemEntry entry = idemStore.get(idem);
                    if (!Objects.equals(entry.fingerprint(), fingerprint)) {
                        sendJson(ex, 409, "{\"error\":\"idempotency_conflict\",\"message\":\"payload mismatch\"}");
                        return;
                    }
                    sendJson(ex, 200, entry.jsonResponse());
                    return;
                }
                int after = balance.addAndGet(-amt);
                Map<String, Object> txMap = new ConcurrentHashMap<>();
                txMap.put("id", "tx-acme-" + seq.incrementAndGet());
                txMap.put("tenant_id", "acme");
                txMap.put("from_user_id", "usr-alice");
                txMap.put("recipient", recipient);
                txMap.put("amount_cents", amt);
                txMap.put("currency", currency);
                txMap.put("memo", body.path("memo").asText(""));
                if (idem != null) txMap.put("idempotency_key", idem);
                txMap.put("status", "COMPLETED");
                txMap.put("balance_after_cents", after);
                txMap.put("created_at", "2026-12-01T00:00:00Z");
                String tx = MAPPER.writeValueAsString(txMap);
                if (idem != null) idemStore.put(idem, new StoredIdemEntry(fingerprint, tx));
                sendJson(ex, 201, tx);
                return;
            }
            sendJson(ex, 404, "{\"error\":\"not_found\"}");
        });
        server.start();
        return server;
    }

    private static void sendJson(HttpExchange ex, int code, String json) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json");
        ex.sendResponseHeaders(code, bytes.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(bytes);
        }
    }
}
