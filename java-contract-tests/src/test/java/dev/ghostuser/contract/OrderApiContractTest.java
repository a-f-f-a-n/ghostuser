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
import java.time.Duration;
import java.util.List;
import java.util.Map;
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
    private static final Set<String> VALID_CURRENCIES = Set.of("CAD", "USD", "EUR");
    private static final Set<String> VALID_STATUSES = Set.of("PENDING", "APPROVED", "SETTLED", "CANCELLED");

    private static HttpServer embeddedServer;
    private static String baseUrl;

    @BeforeAll
    static void setupTarget() throws IOException {
        String envUrl = System.getenv("GHOSTUSER_TARGET_URL");
        if (envUrl != null && !envUrl.isBlank()) {
            baseUrl = envUrl.replaceAll("/+$", "");
            return;
        }
        embeddedServer = startEmbeddedFixture();
        baseUrl = "http://127.0.0.1:" + embeddedServer.getAddress().getPort();
    }

    @AfterAll
    static void teardown() {
        if (embeddedServer != null) {
            embeddedServer.stop(0);
        }
    }

    @Test
    void openApiSpecExposesStatefulLinksAndOrderSchema() throws Exception {
        HttpRequest req = HttpRequest.newBuilder(URI.create(baseUrl + "/openapi.json"))
                .GET()
                .build();
        HttpResponse<String> resp = CLIENT.send(req, HttpResponse.BodyHandlers.ofString());
        assertEquals(200, resp.statusCode(), "GET /openapi.json must succeed");

        JsonNode spec = MAPPER.readTree(resp.body());
        assertEquals("3.0.3", spec.path("openapi").asText());
        JsonNode createLinks = spec.path("paths").path("/api/orders").path("post")
                .path("responses").path("201").path("links");
        assertTrue(createLinks.has("GetCreatedOrder"), "OpenAPI 201 response must declare GetCreatedOrder link");
        assertTrue(createLinks.has("PatchCreatedOrder"), "OpenAPI 201 response must declare PatchCreatedOrder link");
        assertTrue(createLinks.has("DeleteCreatedOrder"), "OpenAPI 201 response must declare DeleteCreatedOrder link");
        assertTrue(spec.path("components").path("schemas").path("Order").path("required").size() >= 6);
    }

    @Test
    void enforcesAuthPropagatesTraceparentAndRejectsCrossTenantIdor() throws Exception {
        String traceId = "4bf92f3577b34da6a3ce929d0e0e4736";
        String traceparent = "00-" + traceId + "-00f067aa0ba902b7-01";

        HttpResponse<String> unauth = CLIENT.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/api/orders"))
                        .header("traceparent", traceparent)
                        .GET()
                        .build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertEquals(401, unauth.statusCode(), "Unauthenticated GET /api/orders must return 401");
        String echoedTrace = unauth.headers().firstValue("x-trace-id").orElse("");
        assertEquals(traceId, echoedTrace, "Target must propagate W3C traceparent into X-Trace-Id");

        String token = loginAsAlice(traceparent);
        HttpResponse<String> idorResp = CLIENT.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/api/orders/ord-globex-1"))
                        .header("Authorization", "Bearer " + token)
                        .header("traceparent", traceparent)
                        .GET()
                        .build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertEquals(403, idorResp.statusCode(), "Acme tenant accessing Globex order must be rejected with 403");
    }

    @Test
    void statefulOrderLifecycleMatchesStrictContractAndOptimisticLocking() throws Exception {
        String traceparent = "00-11112222333344445555666677778888-9999aaaabbbbcccc-01";
        String token = loginAsAlice(traceparent);

        String createBody = MAPPER.writeValueAsString(Map.of(
                "title", "JUnit5 Contract Verification Order",
                "amount_cents", 8750,
                "currency", "CAD",
                "notes", "Strict Java contract probe"
        ));
        HttpResponse<String> created = CLIENT.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/api/orders"))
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

        HttpResponse<String> fetched = CLIENT.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/api/orders/" + orderId))
                        .header("Authorization", "Bearer " + token)
                        .GET()
                        .build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertEquals(200, fetched.statusCode());
        assertValidOrderContract(MAPPER.readTree(fetched.body()));

        HttpResponse<String> patched = CLIENT.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/api/orders/" + orderId))
                        .header("Authorization", "Bearer " + token)
                        .header("Content-Type", "application/json")
                        .method("PATCH", HttpRequest.BodyPublishers.ofString("{\"status\":\"APPROVED\",\"version\":1}"))
                        .build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertEquals(200, patched.statusCode());
        assertEquals(2, MAPPER.readTree(patched.body()).get("version").asInt());

        HttpResponse<String> stalePatch = CLIENT.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/api/orders/" + orderId))
                        .header("Authorization", "Bearer " + token)
                        .header("Content-Type", "application/json")
                        .method("PATCH", HttpRequest.BodyPublishers.ofString("{\"status\":\"SETTLED\",\"version\":1}"))
                        .build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertEquals(409, stalePatch.statusCode(), "Stale optimistic lock version must return 409 Conflict");

        HttpResponse<String> deleted = CLIENT.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/api/orders/" + orderId))
                        .header("Authorization", "Bearer " + token)
                        .DELETE()
                        .build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertEquals(204, deleted.statusCode());

        HttpResponse<String> afterDelete = CLIENT.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/api/orders/" + orderId))
                        .header("Authorization", "Bearer " + token)
                        .GET()
                        .build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertEquals(404, afterDelete.statusCode());
    }

    @Test
    void idempotencyKeyTransferReplayPreventsDoubleDebit() throws Exception {
        String token = loginAsAlice("00-aaaa2222333344445555666677778888-1111aaaabbbbcccc-01");
        String idemKey = "junit5-idem-" + System.nanoTime();
        String payload = MAPPER.writeValueAsString(Map.of(
                "recipient", "JUnit Clearing House",
                "amount_cents", 500,
                "currency", "CAD"
        ));

        HttpResponse<String> first = CLIENT.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/api/transfers"))
                        .header("Authorization", "Bearer " + token)
                        .header("Idempotency-Key", idemKey)
                        .header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(payload))
                        .build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertEquals(201, first.statusCode());
        JsonNode firstJson = MAPPER.readTree(first.body());

        HttpResponse<String> replay = CLIENT.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/api/transfers"))
                        .header("Authorization", "Bearer " + token)
                        .header("Idempotency-Key", idemKey)
                        .header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(payload))
                        .build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertEquals(200, replay.statusCode(), "Idempotency-Key replay must return 200");
        JsonNode replayJson = MAPPER.readTree(replay.body());
        assertEquals(firstJson.get("id").asText(), replayJson.get("id").asText());
        assertEquals(firstJson.get("balance_after_cents").asInt(), replayJson.get("balance_after_cents").asInt());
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
        assertTrue(node.has("version") && node.get("version").isIntegralNumber());
    }

    private static String loginAsAlice(String traceparent) throws Exception {
        HttpResponse<String> resp = CLIENT.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/api/auth/login"))
                        .header("Content-Type", "application/json")
                        .header("traceparent", traceparent)
                        .POST(HttpRequest.BodyPublishers.ofString("{\"email\":\"alice@acme.test\",\"password\":\"Password123!\"}"))
                        .build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertEquals(200, resp.statusCode());
        return MAPPER.readTree(resp.body()).get("token").asText();
    }

    private static HttpServer startEmbeddedFixture() throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        Map<String, Map<String, Object>> orders = new ConcurrentHashMap<>();
        orders.put("ord-globex-1", Map.of("id", "ord-globex-1", "tenant_id", "globex", "title", "Secret",
                "amount_cents", 95000, "currency", "USD", "status", "APPROVED", "version", 1));
        Map<String, String> idemStore = new ConcurrentHashMap<>();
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
                        {"openapi":"3.0.3","components":{"schemas":{"Order":{"required":["id","tenant_id","title","amount_cents","currency","status"]}}},"paths":{"/api/orders":{"post":{"responses":{"201":{"links":{"GetCreatedOrder":{"operationId":"getOrder"},"PatchCreatedOrder":{"operationId":"patchOrder"},"DeleteCreatedOrder":{"operationId":"deleteOrder"}}}}}}}}""");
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
                Map<String, Object> order = new ConcurrentHashMap<>(Map.of(
                        "id", id, "tenant_id", "acme", "title", body.get("title").asText(),
                        "amount_cents", body.get("amount_cents").asInt(),
                        "currency", body.get("currency").asText(),
                        "status", "PENDING", "version", 1
                ));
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
                if (idem != null && idemStore.containsKey(idem)) {
                    sendJson(ex, 200, idemStore.get(idem));
                    return;
                }
                JsonNode body = MAPPER.readTree(ex.getRequestBody());
                int after = balance.addAndGet(-body.get("amount_cents").asInt());
                String tx = MAPPER.writeValueAsString(Map.of(
                        "id", "tx-acme-" + seq.incrementAndGet(),
                        "balance_after_cents", after
                ));
                if (idem != null) idemStore.put(idem, tx);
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
