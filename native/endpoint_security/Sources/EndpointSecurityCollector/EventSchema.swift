/// Event-type and source constants for the Endpoint Security collector.
///
/// Every value mirrors the shared MacSOC event contract (schemas/event.schema.json
/// and core.contracts.Event) read-only: this file never edits the contract, it only
/// adopts its shape. The collector is notification-only: it observes Endpoint
/// Security events and never makes blocking or authorization decisions.

import EndpointSecurity
import Foundation

/// Source string stamped on every event produced by this collector.
public let ESCollectorEventSource = "Endpoint Security"

/// MacSOC event_type strings produced from Endpoint Security notify events.
/// These align with schemas/event.schema.json (free-form string, e.g.
/// process_exec, file_modified, socket_connect).
public enum ESCollectorEventType: String, Sendable {
    case processExec = "process_exec"
    case processExit = "process_exit"
    case processFork = "process_fork"
    case fileModified = "file_modified"
    case fileCreated = "file_created"
    case fileDeleted = "file_deleted"
    case fileRenamed = "file_renamed"
    case mount = "mount"
    case authObserved = "auth_observed"   // observed only, never decided
    case configChange = "config_change"
    case unknown = "unknown"
}

/// Maps an Endpoint Security notify event type constant to a MacSOC event_type.
/// Only notification (observe) types are mapped; authorization types are out of
/// scope for this phase and are intentionally absent.
public func macsocEventType(forNotifyType notifyType: String) -> ESCollectorEventType {
    switch notifyType {
    case "ES_EVENT_TYPE_NOTIFY_EXEC":        return .processExec
    case "ES_EVENT_TYPE_NOTIFY_EXIT":        return .processExit
    case "ES_EVENT_TYPE_NOTIFY_FORK":        return .processFork
    case "ES_EVENT_TYPE_NOTIFY_WRITE":       return .fileModified
    case "ES_EVENT_TYPE_NOTIFY_CREATE":      return .fileCreated
    case "ES_EVENT_TYPE_NOTIFY_UNLINK":      return .fileDeleted
    case "ES_EVENT_TYPE_NOTIFY_RENAME":      return .fileRenamed
    case "ES_EVENT_TYPE_NOTIFY_MOUNT":       return .mount
    case "ES_EVENT_TYPE_NOTIFY_AUTH_EXEC", "ES_EVENT_TYPE_AUTH_EXEC":
    return .authObserved
    default:                                 return .unknown
    }
}

/// Maps a native es_event_type_t constant to a MacSOC event_type.
/// Only notification (observe) types produce mapped values; AUTH types are
/// out of scope for this phase and map to .unknown (they must never be acted
/// on by this collector).
public func macsocEventType(forEventType eventType: es_event_type_t) -> ESCollectorEventType {
    switch eventType {
    case ES_EVENT_TYPE_NOTIFY_EXEC:        return .processExec
    case ES_EVENT_TYPE_NOTIFY_EXIT:        return .processExit
    case ES_EVENT_TYPE_NOTIFY_FORK:        return .processFork
    case ES_EVENT_TYPE_NOTIFY_WRITE:       return .fileModified
    case ES_EVENT_TYPE_NOTIFY_CREATE:      return .fileCreated
    case ES_EVENT_TYPE_NOTIFY_UNLINK:      return .fileDeleted
    case ES_EVENT_TYPE_NOTIFY_RENAME:      return .fileRenamed
    case ES_EVENT_TYPE_NOTIFY_MOUNT:       return .mount
    case ES_EVENT_TYPE_NOTIFY_OPEN, ES_EVENT_TYPE_NOTIFY_CLOSE,
         ES_EVENT_TYPE_NOTIFY_EXCHANGEDATA, ES_EVENT_TYPE_NOTIFY_SETATTRLIST,
         ES_EVENT_TYPE_NOTIFY_SETEXTATTR, ES_EVENT_TYPE_NOTIFY_SETFLAGS,
         ES_EVENT_TYPE_NOTIFY_SETMODE, ES_EVENT_TYPE_NOTIFY_SETOWNER,
         ES_EVENT_TYPE_NOTIFY_MMAP, ES_EVENT_TYPE_NOTIFY_LINK,
         ES_EVENT_TYPE_NOTIFY_UNMOUNT:
    return .unknown
    case ES_EVENT_TYPE_AUTH_EXEC, ES_EVENT_TYPE_AUTH_OPEN,
         ES_EVENT_TYPE_AUTH_KEXTLOAD, ES_EVENT_TYPE_AUTH_MOUNT,
         ES_EVENT_TYPE_AUTH_RENAME, ES_EVENT_TYPE_AUTH_SIGNAL,
         ES_EVENT_TYPE_AUTH_UNLINK, ES_EVENT_TYPE_AUTH_MMAP,
         ES_EVENT_TYPE_AUTH_MPROTECT:
    return .unknown
    default:                                 return .unknown
    }
}

/// Required keys in a raw event dictionary consumed by the normalizer.
public enum ESCollectorRawKey {
    public static let eventId = "event_id"
    public static let timestamp = "timestamp"
    public static let eventType = "event_type"
    public static let processIdentity = "process_identity"
    public static let userIdentity = "user_identity"
    public static let objectIdentity = "object_identity"
}

/// Required keys inside process_identity (pid is mandatory per the event schema).
public enum ESCollectorProcessKey {
    public static let pid = "pid"
    public static let startTime = "start_time"
    public static let name = "name"
    public static let path = "path"
    public static let uid = "uid"
}
