/// Types for the OSLog bridge prototype.
///
/// Field names mirror the shared MacSOC Event contract (schemas/event.schema.json /
/// core.contracts.Event) read-only: this file adopts the contract shape, it never
/// edits the contract. event_source is always "OSLog" for this bridge.
import Foundation

public let OSLogCollectorEventSource = "OSLog"

/// Required keys in a raw OSLog entry dictionary consumed by the normalizer.
public enum OSLogRawKey {
    public static let eventId = "event_id"
    public static let timestamp = "timestamp"
    public static let eventType = "event_type"
    public static let processIdentity = "process_identity"
    public static let userIdentity = "user_identity"
    public static let objectIdentity = "object_identity"
    /// When true, the entry contains private data that must be redacted before
    /// delivery (OSLog private messages are inaccessible without authorization).
    public static let isPrivate = "is_private"
}

/// Keys inside object_identity for OSLog entries.
public enum OSLogObjectKey {
    public static let message = "message"
    public static let subsystem = "subsystem"
    public static let category = "category"
    public static let process = "process"
    public static let privacyRedacted = "privacy_redacted"
}

/// Default event_type for OSLog entries (Unified Logging, not a security event type).
public let OSLogDefaultEventType = "oslog_entry"
