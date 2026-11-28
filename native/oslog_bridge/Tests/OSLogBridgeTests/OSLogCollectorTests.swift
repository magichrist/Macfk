import XCTest
@testable import OSLogBridge

final class OSLogCollectorTests: XCTestCase {
    func testUnavailableStoreReportsGapWithRequiredPermission() {
        enum TestError: Error { case denied }
        let collector = OSLogCollector(storeFactory: { throw TestError.denied })

        let result = collector.collect()

        guard case .unavailable(let reason, let requiredPermission) = result.status else {
            return XCTFail("Expected unavailable status, got \(result.status)")
        }
        XCTAssertFalse(reason.isEmpty, "unavailability reason must be explicit")
        XCTAssertNotNil(requiredPermission, "required permission must be named")
        XCTAssertTrue(result.events.isEmpty)
        XCTAssertFalse(result.retentionExplanation.isEmpty)
    }

    func testCollectorInitializesWithDefaultStoreFactory() {
        // Constructing must not crash; invoking the default factory may require
        // entitlements on this host and is intentionally not exercised here.
        let collector = OSLogCollector()
        _ = collector.storeFactory
    }
}
