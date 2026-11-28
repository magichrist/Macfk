/// Normalizes raw OSLog entry dictionaries into OSLogTypedEvent values shaped
/// like the shared MacSOC Event contract.
///
/// Privacy-aware: entries flagged as private have their message text redacted
/// before delivery, since OSLog private message content is inaccessible without
/// authorization. The normalizer is pure (synthetic dictionaries in, typed
/// events out) so it can be unit-tested without the Unified Logging entitlements.
import Foundation

public enum OSLogNormalizerError: Error, Sendable {
    case missingRequiredField(String)
}

public final class OSLogNormalizer: Sendable {
    public init() {}

    /// Normalizes a raw OSLog entry dictionary. Throws when the timestamp is
    /// missing — an OSLog entry without a time cannot be placed on a timeline.
    /// Never silently produces an incomplete event.
    public func normalize(raw: [String: Any]) throws -> OSLogTypedEvent {
        guard let timestamp = raw[OSLogRawKey.timestamp] as? String, !timestamp.isEmpty else {
            throw OSLogNormalizerError.missingRequiredField(OSLogRawKey.timestamp)
        }

        let eventId = (raw[OSLogRawKey.eventId] as? String) ?? UUID().uuidString
        let eventType = (raw[OSLogRawKey.eventType] as? String) ?? OSLogDefaultEventType
        let processIdentity = (raw[OSLogRawKey.processIdentity] as? [String: Any]) ?? [:]
        let userIdentity = (raw[OSLogRawKey.userIdentity] as? [String: Any]) ?? [:]

        var objectIdentity = (raw[OSLogRawKey.objectIdentity] as? [String: Any]) ?? [:]
        if raw[OSLogRawKey.isPrivate] as? Bool == true {
            // OSLog private messages are not accessible without authorization;
            // redact rather than leak or fabricate content.
            objectIdentity[OSLogObjectKey.message] = "[redacted]"
            objectIdentity[OSLogObjectKey.privacyRedacted] = true
        }

        return OSLogTypedEvent(
            eventId: eventId,
            timestamp: timestamp,
            eventType: eventType,
            processIdentity: processIdentity,
            userIdentity: userIdentity,
            objectIdentity: objectIdentity,
            rawEvidenceReference: raw["raw_evidence_reference"] as? String
        )
    }
}
