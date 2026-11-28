/// Notification-only Endpoint Security client.
///
/// MacSOC observes Endpoint Security events and never makes blocking or
/// authorization decisions. The client subscribes to NOTIFY events only; AUTH
/// events are never responded to (we never call es_respond_auth_result or
/// es_respond_flags_result, which are not even referenced in this target).
///
/// es_client_t is opaque in Swift, so the client handle is stored as an
/// OpaquePointer. Opening a live client requires the
/// com.apple.developer.endpoint-security.client entitlement, root, and Full
/// Disk Access approval; when that is unavailable es_new_client returns
/// ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED / ERR_NOT_PERMITTED and the caller
/// must report a collection gap and degrade to snapshot collection.
import CMacsocBridge
import Dispatch
import EndpointSecurity
import Foundation

public final class ESClient: Sendable {
    /// Observation-only client: subscribes to NOTIFY events and never blocks,
    /// allows, or denies any operation. es_new_client takes no flags, so there
    /// is no flag constant to reference; notification-only behavior is
    /// enforced by subscribing to NOTIFY event types only and never calling
    /// any es_respond_* API (none are referenced in this target).
    public static let notificationOnly: Bool = true

    private var client: OpaquePointer? = nil

    public init() {}

    /// Opens the ES client and subscribes to the notification event types.
    ///
    /// Returns ES_RETURN_SUCCESS when the client is open and subscribed.
    /// Delivery is asynchronous through `handler`, which receives bridged
    /// dictionaries on an ES-managed serial queue.
    public func start(queue: DispatchQueue, handler: @escaping @Sendable ([String: Any]) -> Void) -> es_return_t {
        var client: OpaquePointer? = nil
        let result = es_new_client(&client) { (_, message) in
            let msg = message.pointee
            // Notification-only path: AUTH events are ignored — they are
            // neither decided nor responded to.
            guard msg.action_type == ES_ACTION_TYPE_NOTIFY else { return }
            let dict = Self.bridge(message: msg)
            handler(dict)
        }

        guard result == ES_NEW_CLIENT_RESULT_SUCCESS, let openedClient = client else {
            return ES_RETURN_ERROR
        }
        self.client = openedClient

        let events: [es_event_type_t] = [
            ES_EVENT_TYPE_NOTIFY_EXEC,
            ES_EVENT_TYPE_NOTIFY_EXIT,
            ES_EVENT_TYPE_NOTIFY_FORK,
            ES_EVENT_TYPE_NOTIFY_WRITE,
            ES_EVENT_TYPE_NOTIFY_CREATE,
            ES_EVENT_TYPE_NOTIFY_UNLINK,
            ES_EVENT_TYPE_NOTIFY_RENAME,
            ES_EVENT_TYPE_NOTIFY_MOUNT,
        ]
        events.withUnsafeBufferPointer {
            _ = es_subscribe(openedClient, $0.baseAddress!, UInt32($0.count))
        }

        _ = queue
        return ES_RETURN_SUCCESS
    }

    public func stop() {
        if let client {
            _ = es_delete_client(client)
        }
        self.client = nil
    }

    /// Bridges a native es_message_t to the dictionary shape consumed by
    /// EventNormalizer. Only observation-safe fields are extracted.
    public static func bridge(message msg: es_message_t) -> [String: Any] {
        var dict: [String: Any] = [
            "event_id": UUID().uuidString,
            "event_source": ESCollectorEventSource,
        ]

        // timespec -> UTC ISO 8601 timestamp.
        let ts = msg.time
        let date = Date(timeIntervalSince1970: Double(ts.tv_sec) + Double(ts.tv_nsec) / 1_000_000_000)
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        dict["timestamp"] = formatter.string(from: date)

        dict["event_type"] = macsocEventType(forEventType: msg.event_type).rawValue

        // Process identity: pid is extracted from the process audit token;
        // signing metadata comes straight from the process struct.
        let process = msg.process.pointee
        var processIdentity: [String: Any] = [
            "pid": Int(macsoc_pid_from_audit_token(process.audit_token)),
        ]
        if let signingId = string(from: process.signing_id), !signingId.isEmpty {
            processIdentity["signing_id"] = signingId
        }
        if let teamId = string(from: process.team_id), !teamId.isEmpty {
            processIdentity["team_id"] = teamId
        }
        // process.executable is a non-null es_file_t pointer in this SDK.
        if let path = string(from: process.executable.pointee.path), !path.isEmpty {
            processIdentity["path"] = path
            processIdentity["name"] = (path as NSString).lastPathComponent
        }
        dict["process_identity"] = processIdentity

        // Object identity from the event union, populated only for event types
        // where the target object is directly available in this prototype.
        switch msg.event_type {
        case ES_EVENT_TYPE_NOTIFY_EXEC:
            if let path = string(from: msg.event.exec.target.pointee.executable.pointee.path), !path.isEmpty {
                dict["object_identity"] = ["path": path]
            }
        default:
            // File create/delete/modify/rename and mount events: object
            // identity is intentionally left empty here; the normalizer does
            // not require it.
            break
        }

        return dict
    }

    /// Converts an es_string_token_t to a Swift String without assuming
    /// null termination.
    private static func string(from token: es_string_token_t) -> String? {
        guard token.length > 0, let data = token.data else { return nil }
        return data.withMemoryRebound(to: UInt8.self, capacity: Int(token.length)) {
            String(bytes: UnsafeBufferPointer(start: $0, count: Int(token.length)), encoding: .utf8)
        }
    }
}
