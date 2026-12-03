package com.incidentcopilot.gateway;

import com.incidentcopilot.gateway.IncidentModels.IncidentRecord;
import com.incidentcopilot.gateway.IncidentModels.IncidentStatus;

import java.time.Instant;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Thread-safe incident store with alert-storm fingerprint deduplication.
 */
public class IncidentStore {

    private final ConcurrentHashMap<String, IncidentRecord> byId = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, String> activeByFingerprint = new ConcurrentHashMap<>();

    public synchronized IngestResult ingestOrDeduplicate(String service, String rawLog) {
        String safeService = (service == null || service.isBlank()) ? "auto" : service.trim();
        String fp = IncidentModels.computeFingerprint(safeService, rawLog);

        String existingId = activeByFingerprint.get(fp);
        if (existingId != null) {
            IncidentRecord existing = byId.get(existingId);
            if (existing != null && existing.status() != IncidentStatus.RESOLVED) {
                IncidentRecord updated = existing.withOccurrenceAndStatus(existing.status(), existing.rcaJson());
                byId.put(existingId, updated);
                return new IngestResult(updated, true);
            }
        }

        String id = "GW-" + UUID.randomUUID().toString().substring(0, 8).toUpperCase();
        Instant now = Instant.now();
        IncidentRecord created = new IncidentRecord(
                id,
                safeService,
                fp,
                rawLog,
                IncidentStatus.INVESTIGATING,
                1,
                now,
                now,
                null
        );
        byId.put(id, created);
        activeByFingerprint.put(fp, id);
        return new IngestResult(created, false);
    }

    public Optional<IncidentRecord> findById(String id) {
        return Optional.ofNullable(byId.get(id));
    }

    public List<IncidentRecord> listAll() {
        return byId.values().stream()
                .sorted(Comparator.comparing(IncidentRecord::updatedAt).reversed())
                .toList();
    }

    public Optional<IncidentRecord> attachAnalysis(String id, IncidentStatus status, String rcaJson) {
        return Optional.ofNullable(byId.computeIfPresent(id, (k, rec) -> rec.withStatus(status, rcaJson)));
    }

    public Optional<IncidentRecord> resolve(String id) {
        return Optional.ofNullable(byId.computeIfPresent(id, (k, rec) -> {
            activeByFingerprint.remove(rec.fingerprint(), id);
            return rec.withStatus(IncidentStatus.RESOLVED, rec.rcaJson());
        }));
    }

    public int count() {
        return byId.size();
    }

    public record IngestResult(IncidentRecord record, boolean deduplicated) {
    }
}
