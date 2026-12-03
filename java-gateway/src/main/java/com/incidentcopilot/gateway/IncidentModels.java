package com.incidentcopilot.gateway;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.HexFormat;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Domain models, fingerprint normalization, and lightweight JSON helpers for the Java Gateway.
 */
public final class IncidentModels {

    private IncidentModels() {
    }

    public enum IncidentStatus {
        OPEN,
        INVESTIGATING,
        RCA_READY,
        ENGINE_UNAVAILABLE,
        RESOLVED
    }

    public record IncidentRequest(String service, String rawLog) {
    }

    public record IncidentRecord(
            String id,
            String service,
            String fingerprint,
            String rawLog,
            IncidentStatus status,
            int occurrenceCount,
            Instant createdAt,
            Instant updatedAt,
            String rcaJson
    ) {
        public IncidentRecord withOccurrenceAndStatus(IncidentStatus nextStatus, String nextRcaJson) {
            return new IncidentRecord(
                    id,
                    service,
                    fingerprint,
                    rawLog,
                    nextStatus,
                    occurrenceCount + 1,
                    createdAt,
                    Instant.now(),
                    nextRcaJson != null ? nextRcaJson : rcaJson
            );
        }

        public IncidentRecord withStatus(IncidentStatus nextStatus, String nextRcaJson) {
            return new IncidentRecord(
                    id,
                    service,
                    fingerprint,
                    rawLog,
                    nextStatus,
                    occurrenceCount,
                    createdAt,
                    Instant.now(),
                    nextRcaJson != null ? nextRcaJson : rcaJson
            );
        }

        public String toJson() {
            String rcaField = (rcaJson != null && !rcaJson.isBlank()) ? rcaJson : "null";
            return "{"
                    + "\"id\":" + jsonString(id) + ","
                    + "\"service\":" + jsonString(service) + ","
                    + "\"fingerprint\":" + jsonString(fingerprint) + ","
                    + "\"status\":" + jsonString(status.name()) + ","
                    + "\"occurrence_count\":" + occurrenceCount + ","
                    + "\"created_at\":" + jsonString(createdAt.toString()) + ","
                    + "\"updated_at\":" + jsonString(updatedAt.toString()) + ","
                    + "\"ai_analysis\":" + rcaField
                    + "}";
        }
    }

    /**
     * Computes a deterministic SHA-256 fingerprint after stripping timestamps and dynamic numbers
     * so duplicate alert storms collapse cleanly onto a single incident record.
     */
    public static String computeFingerprint(String service, String rawLog) {
        String normalized = (service == null ? "unknown" : service.trim().toLowerCase())
                + "::"
                + rawLog.replaceAll("\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z?", "<TS>")
                        .replaceAll("\\d+", "<N>")
                        .replaceAll("\\s+", " ")
                        .trim()
                        .toLowerCase();
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(normalized.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash).substring(0, 16);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public static String extractJsonString(String json, String key) {
        if (json == null) {
            return null;
        }
        Pattern pattern = Pattern.compile("\"" + Pattern.quote(key) + "\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"");
        Matcher matcher = pattern.matcher(json);
        if (!matcher.find()) {
            return null;
        }
        return unescapeJson(matcher.group(1));
    }

    public static String jsonString(String value) {
        if (value == null) {
            return "null";
        }
        StringBuilder sb = new StringBuilder(value.length() + 4);
        sb.append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
        return sb.toString();
    }

    private static String unescapeJson(String value) {
        StringBuilder sb = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '\\' && i + 1 < value.length()) {
                char next = value.charAt(++i);
                switch (next) {
                    case 'n' -> sb.append('\n');
                    case 'r' -> sb.append('\r');
                    case 't' -> sb.append('\t');
                    case '"' -> sb.append('"');
                    case '\\' -> sb.append('\\');
                    case '/' -> sb.append('/');
                    default -> sb.append(next);
                }
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }
}
