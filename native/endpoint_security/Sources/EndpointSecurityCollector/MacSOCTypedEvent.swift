/// A normalized, Swift-native event shaped exactly like the shared MacSOC
/// Event contract (core.contracts.Event / schemas/event.schema.json).
///
/// This is a read-only mirror: fields, required keys, and timestamp format
/// follow the contract. The collector never edits core.contracts or schemas.
import Foundation

public struct MacSOCTypedEvent: Sendable {
    /// Globally unique event identifier.
    public let eventId: String
    /// UTC event timestamp (ISO 8601, e.g. "2026-11-27T12:00:00Z").
    public let timestamp: String
    /// Event type, e.g. "process_exec", "file_modified", "mount".
    public let eventType: String
    /// Process identity: at minimum ["pid": Int]; may include start_time, name,
    /// path, uid (PID reuse disambiguation via start_time).
    public let processIdentity: [String: Any]
    /// User identity: may include uid, username.
    public let userIdentity: [String: Any]
    /// Object identity: the object the event acts on, e.g. a file path.
    public let objectIdentity: [String: Any]
    /// Event source, always "Endpoint Security" for this collector.
    public let eventSource: String
    /// Optional reference to raw evidence for this event.
    public let rawEvidenceReference: String?

    public init(
        eventId: String,
        timestamp: String,
        eventType: String,
        processIdentity: [String: Any],
        userIdentity: [String: Any] = [:],
        objectIdentity: [String: Any] = [:],
        eventSource: String = ESCollectorEventSource,
        rawEvidenceReference: String? = nil
    ) {
        self.eventId = eventId
        self.timestamp = timestamp
        self.eventType = eventType
        self.processIdentity = processIdentity
        self.userIdentity = userIdentity
        self.objectIdentity = objectIdentity
        self.eventSource = eventSource
        self.rawEvidenceReference = rawEvidenceReference
    }

    /// Dictionary form suitable for JSON serialization and delivery to the
    /// Python platform. Values are plist-compatible (String, Int, Bool,
    /// [String: Any], arrays).
    public var dictionary: [String: Any] {
        var dict: [String: Any] = [
            "event_id": eventId,
            "timestamp": timestamp,
            "event_type": eventType,
            "process_identity": processIdentity,
            "user_identity": userIdentity,
            "object_identity": objectIdentity,
            "event_source": eventSource,
        ]
        if let rawEvidenceReference {
            dict["raw_evidence_reference"] = rawEvidenceReference
        }
        return dict
    }
}

extension MacSOCTypedEvent {
    /// Returns true when every dictionary value is plist-compatible, which is
    /// required before JSONSerialization can turn the event into bytes.
    public var isPlistCompatible: Bool {
        JSONSerialization.isValidJSONObject(dictionary)
    }
}
