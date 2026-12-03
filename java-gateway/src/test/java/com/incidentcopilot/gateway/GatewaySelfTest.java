package com.incidentcopilot.gateway;

import com.incidentcopilot.gateway.IncidentModels.IncidentStatus;
import com.incidentcopilot.gateway.IncidentStore.IngestResult;

/**
 * Dependency-free unit test runner for the Java Incident Gateway.
 * Run via: java -ea -cp out com.incidentcopilot.gateway.GatewaySelfTest
 */
public final class GatewaySelfTest {

    public static void main(String[] args) {
        testFingerprintDeduplication();
        testResolveClearsActiveFingerprint();
        testJsonExtraction();
        System.out.println("ALL JAVA GATEWAY TESTS PASSED (3/3)");
    }

    private static void testFingerprintDeduplication() {
        IncidentStore store = new IncidentStore();
        IngestResult first = store.ingestOrDeduplicate(
                "order-service",
                "2026-12-03T10:14:22Z ERROR SQLTransientConnectionException waiting=47"
        );
        IngestResult second = store.ingestOrDeduplicate(
                "order-service",
                "2026-12-03T10:15:09Z ERROR SQLTransientConnectionException waiting=52"
        );
        assert !first.deduplicated() : "First alert must not be deduplicated";
        assert second.deduplicated() : "Second alert with same shape must deduplicate";
        assert first.record().id().equals(second.record().id()) : "IDs must match";
        assert second.record().occurrenceCount() == 2 : "Occurrence count should increment to 2";
    }

    private static void testResolveClearsActiveFingerprint() {
        IncidentStore store = new IncidentStore();
        IngestResult first = store.ingestOrDeduplicate("payment-service", "RedisCommandTimeoutException 500ms");
        IncidentModels.IncidentRecord resolved = store.resolve(first.record().id()).orElseThrow();
        assert resolved.status() == IncidentStatus.RESOLVED : "Status must become RESOLVED";

        IngestResult reopened = store.ingestOrDeduplicate("payment-service", "RedisCommandTimeoutException 600ms");
        assert !reopened.deduplicated() : "Resolved incident should open a fresh incident ID on recurrence";
    }

    private static void testJsonExtraction() {
        String payload = "{\"service\":\"auth-gateway\",\"raw_log\":\"Line 1\\nSignatureException \\\"kid\\\"\"}";
        String service = IncidentModels.extractJsonString(payload, "service");
        String rawLog = IncidentModels.extractJsonString(payload, "raw_log");
        assert "auth-gateway".equals(service) : "Service extraction failed";
        assert rawLog != null && rawLog.contains("\n") && rawLog.contains("\"kid\"") : "JSON unescaping failed";
    }
}
