/// Predicate builder for OSLogStore queries (time range, process, subsystem,
/// message type). Produces NSPredicate values handed to
/// OSLogStore.entries(matching:). Pure Foundation — no OSLog entitlement needed
/// to construct or test predicates.
import Foundation

public struct OSLogQuery {
    public var startDate: Date?
    public var endDate: Date?
    public var process: String?
    public var subsystem: String?
    public var category: String?
    public var messageType: String?   // "info", "debug", "error", "fault"

        public init(startDate: Date? = nil, endDate: Date? = nil, process: String? = nil,
                subsystem: String? = nil, category: String? = nil, messageType: String? = nil) {
        self.startDate = startDate
        self.endDate = endDate
        self.process = process
        self.subsystem = subsystem
        self.category = category
        self.messageType = messageType
    }

    /// NSPredicate for `OSLogStore.entries(matching:)`. Empty query matches all
    /// entries within the store's retention window.
    public var predicate: NSPredicate {
        var parts: [String] = []
        var args: [Any] = []

        if let startDate {
            parts.append("date >= %@")
            args.append(startDate)
        }
        if let endDate {
            parts.append("date <= %@")
            args.append(endDate)
        }
        if let process {
            parts.append("process == %@")
            args.append(process)
        }
        if let subsystem {
            parts.append("subsystem == %@")
            args.append(subsystem)
        }
        if let category {
            parts.append("category == %@")
            args.append(category)
        }
        if let messageType {
            parts.append("messageType == %@")
            args.append(messageType)
        }

        guard !parts.isEmpty else { return NSPredicate(value: true) }
        return NSPredicate(format: parts.joined(separator: " AND "), argumentArray: args)
    }
}
