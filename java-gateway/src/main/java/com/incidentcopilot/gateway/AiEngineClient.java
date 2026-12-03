package com.incidentcopilot.gateway;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

/**
 * HTTP client bridging the Java Incident Gateway to the Python FastAPI AI Investigation Engine.
 */
public class AiEngineClient {

    private final String baseUrl;
    private final HttpClient httpClient;

    public AiEngineClient(String baseUrl) {
        this.baseUrl = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        this.httpClient = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(Duration.ofSeconds(3))
                .build();
    }

    public AiEngineResult investigate(String incidentId, String service, String rawLog) {
        String payload = "{"
                + "\"incident_id\":" + IncidentModels.jsonString(incidentId) + ","
                + "\"service\":" + (service == null || service.equals("auto") ? "null" : IncidentModels.jsonString(service)) + ","
                + "\"raw_log\":" + IncidentModels.jsonString(rawLog)
                + "}";

        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + "/api/v1/investigate"))
                .timeout(Duration.ofSeconds(15))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(payload))
                .build();

        try {
            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() >= 200 && response.statusCode() < 300) {
                return new AiEngineResult(true, response.body(), null);
            }
            return new AiEngineResult(false, null, "AI Engine returned HTTP " + response.statusCode() + ": " + response.body());
        } catch (Exception ex) {
            return new AiEngineResult(false, null, ex.getClass().getSimpleName() + ": " + ex.getMessage());
        }
    }

    public boolean isHealthy() {
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + "/health"))
                .timeout(Duration.ofSeconds(2))
                .GET()
                .build();
        try {
            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
            return response.statusCode() == 200;
        } catch (Exception ex) {
            return false;
        }
    }

    public record AiEngineResult(boolean ok, String bodyJson, String error) {
    }
}
