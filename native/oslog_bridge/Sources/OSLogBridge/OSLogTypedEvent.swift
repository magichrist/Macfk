import Foundation

/// A normalized OSLog event shaped like the shared MacSOC Event contract
/// (read-only mirror). event_source is always "OSLog".
public struct OSLogTypedEvent {
    public let eventId: String
    public let timestamp: String            // UTC ISO 8601
    public let eventType: String            // "oslog_entry" by default
    public let processIdentity: [String: Any] // pid, process name (when available)
    public let userIdentity: [String: Any]    // uid, username (when available)
    public let objectIdentity: [String: Any]  // message (redacted if private), subsystem, category
    public let eventSource: String = OSLogCollectorEventSource
    public let rawEvidenceReference: String?

    public init(
        eventId: String = UUID().uuidString,
        timestamp: String,
        eventType: String = OSLogDefaultEventType,
        processIdentity: [String: Any] = [:],
        userIdentity: [String: Any] = [:],
        objectIdentity: [String: Any] = [:],
        rawEvidenceReference: String? = nil
    ) {
        self.eventId = eventId
        self.timestamp = timestamp
        self.eventType = eventType
        self.processIdentity = processIdentity
        self.userIdentity = userIdentity
        self.objectIdentity = objectIdentity
        self.rawEvidenceReference = rawEvidenceReference
    }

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
        if let rawEvidenceReference { dict["raw_evidence_reference"] = rawEvidenceReference }
        return dict
    }

    public var isPlistCompatible: Bool {
        JSONSerialization.isValidJSONObject(dictionary)
    }
}
