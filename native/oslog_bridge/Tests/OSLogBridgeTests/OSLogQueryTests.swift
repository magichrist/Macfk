import XCTest
@testable import OSLogBridge

final class OSLogQueryTests: XCTestCase {
    func testTimeRangePredicate() {
        let start = Date(timeIntervalSince1970: 0)
        let end = Date(timeIntervalSince1970: 3600)
        let query = OSLogQuery(startDate: start, endDate: end)
        let predicate = query.predicate

        XCTAssertTrue(predicate.predicateFormat.hasPrefix("date >="))
        XCTAssertTrue(predicate.predicateFormat.contains("date <="))
        // Evaluate against a dummy record to confirm the arguments bind.
        let record: [String: Any] = ["date": start, "process": "x"]
        XCTAssertTrue(predicate.evaluate(with: record))
        let future: [String: Any] = ["date": Date(timeIntervalSince1970: 7200), "process": "x"]
        XCTAssertFalse(predicate.evaluate(with: future))
    }

    func testProcessAndSubsystemPredicate() {
        let query = OSLogQuery(process: "bash", subsystem: "com.apple.securityd")
        let predicate = query.predicate

        XCTAssertTrue(predicate.predicateFormat.hasPrefix("process =="))
        XCTAssertTrue(predicate.predicateFormat.contains("subsystem =="))
        let match: [String: Any] = ["process": "bash", "subsystem": "com.apple.securityd"]
        XCTAssertTrue(predicate.evaluate(with: match))
        let mismatch: [String: Any] = ["process": "other", "subsystem": "com.apple.securityd"]
        XCTAssertFalse(predicate.evaluate(with: mismatch))
    }

    func testCategoryAndMessageTypePredicate() {
        let query = OSLogQuery(category: "auth", messageType: "error")
        let predicate = query.predicate

        XCTAssertTrue(predicate.predicateFormat.hasPrefix("category =="))
        XCTAssertTrue(predicate.predicateFormat.contains("messageType =="))
        let match: [String: Any] = ["category": "auth", "messageType": "error"]
        XCTAssertTrue(predicate.evaluate(with: match))
    }

    func testEmptyQueryMatchesEverything() {
        let predicate = OSLogQuery().predicate
        XCTAssertTrue(predicate.predicateFormat.hasPrefix("TRUE"))
        XCTAssertTrue(predicate.evaluate(with: [:]))
    }
}
