/// Normalizes raw Endpoint Security event dictionaries into MacSOCTypedEvent
/// values shaped like the shared MacSOC Event contract.
///
/// The normalizer is pure: it takes a synthetic or bridged dictionary and
/// returns a typed event. It never touches the Endpoint Security API, so it can
/// be unit-tested without system extension entitlements.
public enum EventNormalizerError: Error, Sendable {
    case missingRequiredField(String)
    case invalidFieldType(String, expected: String)
}

public final class EventNormalizer: Sendable {
    public init() {}

    /// Normalizes a raw event dictionary. Throws when a contract-required field
    /// is missing or malformed. Never silently produces an incomplete event.
    public func normalize(raw: [String: Any]) throws -> MacSOCTypedEvent {
        guard let eventId = raw[ESCollectorRawKey.eventId] as? String, !eventId.isEmpty else {
            throw EventNormalizerError.missingRequiredField(ESCollectorRawKey.eventId)
        }
        guard let timestamp = raw[ESCollectorRawKey.timestamp] as? String, !timestamp.isEmpty else {
            throw EventNormalizerError.missingRequiredField(ESCollectorRawKey.timestamp)
        }
        guard let eventTypeRaw = raw[ESCollectorRawKey.eventType] as? String, !eventTypeRaw.isEmpty else {
            throw EventNormalizerError.missingRequiredField(ESCollectorRawKey.eventType)
        }

        var processIdentity = raw[ESCollectorRawKey.processIdentity] as? [String: Any] ?? [:]
        // process_identity.pid is mandatory in the event contract; without it
        // PID reuse cannot be disambiguated, so this is a hard failure.
        if processIdentity[ESCollectorProcessKey.pid] == nil {
            throw EventNormalizerError.missingRequiredField("\(ESCollectorRawKey.processIdentity).\(ESCollectorProcessKey.pid)")
        }
        processIdentity = normalizeProcessIdentity(processIdentity)

        let userIdentity = (raw[ESCollectorRawKey.userIdentity] as? [String: Any]) ?? [:]
        let objectIdentity = (raw[ESCollectorRawKey.objectIdentity] as? [String: Any]) ?? [:]
        let rawEvidenceReference = raw["raw_evidence_reference"] as? String

        return MacSOCTypedEvent(
            eventId: eventId,
            timestamp: timestamp,
            eventType: eventTypeRaw,
            processIdentity: processIdentity,
            userIdentity: userIdentity,
            objectIdentity: objectIdentity,
            eventSource: ESCollectorEventSource,   // always forced by the collector
            rawEvidenceReference: rawEvidenceReference
        )
    }

    private func normalizeProcessIdentity(_ identity: [String: Any]) -> [String: Any] {
        var normalized = identity
        // Coerce pid / uid to Int when they arrive as numeric types from the
        // native bridge, keeping the dictionary plist-compatible.
        if let pid = normalized[ESCollectorProcessKey.pid] {
            normalized[ESCollectorProcessKey.pid] = coerceToInt(pid)
        }
        if let uid = normalized[ESCollectorProcessKey.uid] {
            normalized[ESCollectorProcessKey.uid] = coerceToInt(uid)
        }
        return normalized
    }

    private func coerceToInt(_ value: Any) -> Any {
        if let intValue = value as? Int { return intValue }
        if let int32Value = value as? Int32 { return Int(int32Value) }
        if let int64Value = value as? Int64 { return Int(int64Value) }
        if let uint32Value = value as? UInt32 { return Int(uint32Value) }
        if let doubleValue = value as? Double { return Int(doubleValue) }
        return value
    }
}
