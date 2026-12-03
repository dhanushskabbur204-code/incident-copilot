package com.incidentcopilot.gateway;

import com.incidentcopilot.gateway.AiEngineClient.AiEngineResult;
import com.incidentcopilot.gateway.IncidentModels.IncidentRecord;
import com.incidentcopilot.gateway.IncidentModels.IncidentStatus;
import com.incidentcopilot.gateway.IncidentStore.IngestResult;
import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Executors;

/**
 * Production Incident Ingestion & Telemetry Gateway (Java 17 HTTP microservice).
 * Handles alert deduplication, incident lifecycle management, and bridges to the Python AI Engine.
 */
public class GatewayServer {

    private final IncidentStore store;
    private final AiEngineClient aiClient;
    private final HttpServer server;

    public GatewayServer(int port, String aiEngineUrl) throws IOException {
        this.store = new IncidentStore();
        this.aiClient = new AiEngineClient(aiEngineUrl);
        this.server = HttpServer.create(new InetSocketAddress(port), 0);
        this.server.setExecutor(Executors.newCachedThreadPool());
        registerRoutes();
    }

    private void registerRoutes() {
        server.createContext("/api/health", this::handleHealth);
        server.createContext("/api/incidents", this::handleIncidents);
    }

    public void start() {
        server.start();
    }

    private void handleHealth(HttpExchange exchange) throws IOException {
        if (handleCorsPreflight(exchange)) {
            return;
        }
        if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
            sendJson(exchange, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        boolean aiUp = aiClient.isHealthy();
        String body = "{"
                + "\"status\":\"ok\","
                + "\"service\":\"incident-gateway-java\","
                + "\"tracked_incidents\":" + store.count() + ","
                + "\"ai_engine_connected\":" + aiUp
                + "}";
        sendJson(exchange, 200, body);
    }

    private void handleIncidents(HttpExchange exchange) throws IOException {
        if (handleCorsPreflight(exchange)) {
            return;
        }
        String path = exchange.getRequestURI().getPath();
        String method = exchange.getRequestMethod().toUpperCase();

        if ("/api/incidents".equals(path) || "/api/incidents/".equals(path)) {
            if ("GET".equals(method)) {
                List<IncidentRecord> all = store.listAll();
                StringBuilder arr = new StringBuilder("[");
                for (int i = 0; i < all.size(); i++) {
                    if (i > 0) arr.append(',');
                    arr.append(all.get(i).toJson());
                }
                arr.append(']');
                sendJson(exchange, 200, arr.toString());
                return;
            }
            if ("POST".equals(method)) {
                handleIngestIncident(exchange);
                return;
            }
            sendJson(exchange, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }

        // Handle /api/incidents/{id} and /api/incidents/{id}/resolve
        String suffix = path.substring("/api/incidents/".length());
        String[] parts = suffix.split("/");
        String id = parts[0];

        if (parts.length == 2 && "resolve".equals(parts[1]) && "POST".equals(method)) {
            Optional<IncidentRecord> resolved = store.resolve(id);
            if (resolved.isPresent()) {
                sendJson(exchange, 200, resolved.get().toJson());
            } else {
                sendJson(exchange, 404, "{\"error\":\"Incident not found\"}");
            }
            return;
        }

        if (parts.length == 1 && "GET".equals(method)) {
            Optional<IncidentRecord> found = store.findById(id);
            if (found.isPresent()) {
                sendJson(exchange, 200, found.get().toJson());
            } else {
                sendJson(exchange, 404, "{\"error\":\"Incident not found\"}");
            }
            return;
        }

        sendJson(exchange, 404, "{\"error\":\"Route not found\"}");
    }

    private void handleIngestIncident(HttpExchange exchange) throws IOException {
        String body = readBody(exchange.getRequestBody());
        String service = IncidentModels.extractJsonString(body, "service");
        String rawLog = IncidentModels.extractJsonString(body, "raw_log");

        if (rawLog == null || rawLog.trim().length() < 5) {
            sendJson(exchange, 400, "{\"error\":\"raw_log is required (min 5 chars)\"}");
            return;
        }

        IngestResult ingest = store.ingestOrDeduplicate(service, rawLog);
        IncidentRecord rec = ingest.record();

        if (!ingest.deduplicated()) {
            AiEngineResult result = aiClient.investigate(rec.id(), rec.service(), rec.rawLog());
            if (result.ok()) {
                rec = store.attachAnalysis(rec.id(), IncidentStatus.RCA_READY, result.bodyJson()).orElse(rec);
            } else {
                String fallback = "{\"gateway_note\":" + IncidentModels.jsonString(result.error()) + "}";
                rec = store.attachAnalysis(rec.id(), IncidentStatus.ENGINE_UNAVAILABLE, fallback).orElse(rec);
            }
        }

        String response = "{"
                + "\"deduplicated\":" + ingest.deduplicated() + ","
                + "\"incident\":" + rec.toJson()
                + "}";
        sendJson(exchange, ingest.deduplicated() ? 200 : 201, response);
    }

    private static boolean handleCorsPreflight(HttpExchange exchange) throws IOException {
        Headers headers = exchange.getResponseHeaders();
        headers.add("Access-Control-Allow-Origin", "*");
        headers.add("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
        headers.add("Access-Control-Allow-Headers", "Content-Type");
        if ("OPTIONS".equalsIgnoreCase(exchange.getRequestMethod())) {
            exchange.sendResponseHeaders(204, -1);
            exchange.close();
            return true;
        }
        return false;
    }

    private static String readBody(InputStream is) throws IOException {
        return new String(is.readAllBytes(), StandardCharsets.UTF_8);
    }

    private static void sendJson(HttpExchange exchange, int statusCode, String json) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.sendResponseHeaders(statusCode, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    public static void main(String[] args) throws IOException {
        int port = Integer.parseInt(System.getenv().getOrDefault("PORT", "8080"));
        String aiEngineUrl = System.getenv().getOrDefault("AI_ENGINE_URL", "http://localhost:8000");
        GatewayServer gateway = new GatewayServer(port, aiEngineUrl);
        gateway.start();
        System.out.println("IncidentCopilot Java Gateway listening on http://localhost:" + port
                + " -> AI Engine at " + aiEngineUrl);
    }
}
