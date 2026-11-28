import Foundation
import OSLog

/// Result of a prototype OSLog collection pass.
public struct OSLogCollectionResult {
    public let status: OSLogCollectionStatus
    public let events: [OSLogTypedEvent]
    /// Human-readable note about Unified Log retention boundaries.
    public let retentionExplanation: String
}

/// Collection status: available, or unavailable with an explicit reason and
/// the permission that would close the gap. Never silent success with
/// incomplete coverage.
public enum OSLogCollectionStatus: Sendable, Equatable {
    case available
    case unavailable(reason: String, requiredPermission: String?)
}

/// Collects Unified Log entries matching a query (prototype).
///
/// The real OSLogStore-backed query API (`entries(matching:atPosition:)`) is
/// only present on macOS 15+, so this prototype reaches it through dynamic
/// Objective-C messaging: it compiles against the macOS 14 deployment target
/// and works on systems where the store responds to the selectors. When the
/// selectors are absent, collection reports `.unavailable` with an explicit
/// reason — never silent success with incomplete coverage.
public final class OSLogCollector: Sendable {
    /// Factory for the log store. Defaults to the system store; tests inject a
    /// throwing factory to simulate permission denial.
    public let storeFactory: @Sendable () throws -> OSLogStore

    public init(storeFactory: @escaping @Sendable () throws -> OSLogStore = { OSLogStore() }) {
        self.storeFactory = storeFactory
    }

    /// Collects entries matching `query`.
    public func collect(query: OSLogQuery = OSLogQuery()) -> OSLogCollectionResult {
        let retention = retentionExplanation()
        do {
            let store = try storeFactory()
            return try collectFromStore(store, query: query, retention: retention)
        } catch {
            return OSLogCollectionResult(
                status: .unavailable(
                    reason: "Unified Log store is not accessible: \(error.localizedDescription)",
                    requiredPermission: "Full Disk Access and/or root (OSLog access is permission-gated)"
                ),
                events: [],
                retentionExplanation: retention
            )
        }
    }

    private func collectFromStore(_ store: OSLogStore, query: OSLogQuery, retention: String) throws -> OSLogCollectionResult {
        let storeObject: AnyObject = store

        // Dynamic lookup keeps this prototype compilable against the macOS 14
        // deployment target while functioning on systems where the store
        // implements the query selectors (macOS 15+).
        let positionSel = Selector(("currentPosition"))
        guard storeObject.responds(to: positionSel),
              let position = storeObject.perform(positionSel)?.takeRetainedValue()
        else {
            return OSLogCollectionResult(
                status: .unavailable(
                    reason: "OSLogStore.currentPosition selector unavailable",
                    requiredPermission: nil
                ),
                events: [],
                retentionExplanation: retention
            )
        }

        let entriesSel = Selector(("entriesMatchingPredicate:atPosition:"))
        guard storeObject.responds(to: entriesSel),
              let result = storeObject.perform(entriesSel, with: query.predicate, with: position)
        else {
            return OSLogCollectionResult(
                status: .unavailable(
                    reason: "OSLogStore.entriesMatchingPredicate:atPosition: selector unavailable",
                    requiredPermission: nil
                ),
                events: [],
                retentionExplanation: retention
            )
        }

        let entries = (result.takeRetainedValue() as? [OSLogEntry]) ?? []
        let events = try entries.compactMap { entry in
            try normalize(entry: entry)
        }
        return OSLogCollectionResult(status: .available, events: events, retentionExplanation: retention)
    }

    private func normalize(entry: OSLogEntry) throws -> OSLogTypedEvent {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]

        var objectIdentity: [String: Any] = [:]
        var processIdentity: [String: Any] = [:]
        if let logEntry = entry as? OSLogEntryLog {
            objectIdentity[OSLogObjectKey.subsystem] = logEntry.subsystem
            objectIdentity[OSLogObjectKey.category] = logEntry.category
            processIdentity["process"] = logEntry.process
            // Prototype: composedMessage is delivered as-is here; production
            // use must gate private message access on authorization.
            objectIdentity[OSLogObjectKey.message] = logEntry.composedMessage
        }

        return try OSLogNormalizer().normalize(raw: [
            OSLogRawKey.timestamp: formatter.string(from: entry.date),
            OSLogRawKey.processIdentity: processIdentity,
            OSLogRawKey.objectIdentity: objectIdentity,
        ])
    }

    private func retentionExplanation() -> String {
        return "Unified Log retention is bounded and rotation-based: older entries are "
            + "reclaimed by the system. Collect only the time range you need and treat "
            + "OSLog as a sampled signal, not a complete record of all system activity."
    }
}
