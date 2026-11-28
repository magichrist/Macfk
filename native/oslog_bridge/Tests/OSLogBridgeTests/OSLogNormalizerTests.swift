import XCTest
@testable import OSLogBridge

final class OSLogNormalizerTests: XCTestCase {
    var sut: OSLogNormalizer!

    override func setUp() {
        super.setUp()
        sut = OSLogNormalizer()
    }

    override func tearDown() {
        sut = nil
        super.tearDown()
    }

    private func validRawEntry() -> [String: Any] {
        [
            "event_id": "oslog-001",
            "timestamp": "2026-11-27T12:00:00Z",
            "event_type": "oslog_entry",
            "process_identity": ["pid": 4242, "process": "bash"],
            "user_identity": ["uid": 501, "username": "alice"],
            "object_identity": [
                "message": "session opened",
                "subsystem": "com.apple.securityd",
                "category": "auth",
            ],
        ]
    }

    func testNormalizeOSLogEntry() throws {
        let event = try sut.normalize(raw: validRawEntry())

        XCTAssertEqual(event.eventId, "oslog-001")
        XCTAssertEqual(event.timestamp, "2026-11-27T12:00:00Z")
        XCTAssertEqual(event.eventType, "oslog_entry")
        // The bridge always stamps its own source.
        XCTAssertEqual(event.eventSource, "OSLog")
        XCTAssertEqual(event.processIdentity["pid"] as? Int, 4242)
        XCTAssertEqual(event.processIdentity["process"] as? String, "bash")
        XCTAssertEqual((event.objectIdentity["message"] as? String) ?? "", "session opened")
        XCTAssertEqual((event.objectIdentity["subsystem"] as? String) ?? "", "com.apple.securityd")
        XCTAssertEqual((event.objectIdentity["category"] as? String) ?? "", "auth")
        XCTAssertTrue(event.timestamp.hasSuffix("Z"))
        XCTAssertTrue(event.isPlistCompatible)

        let data = try JSONSerialization.data(withJSONObject: event.dictionary)
        let decoded = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(decoded["event_source"] as? String, "OSLog")
    }

    func testPrivateMessageIsRedacted() throws {
        var raw = validRawEntry()
        raw["event_id"] = "oslog-002"
        raw["is_private"] = true
        raw["object_identity"] = [
            "message": "private session details",
            "subsystem": "com.apple.securityd",
        ]

        let event = try sut.normalize(raw: raw)
        XCTAssertEqual((event.objectIdentity["message"] as? String) ?? "", "[redacted]")
        XCTAssertEqual((event.objectIdentity["privacy_redacted"] as? Bool) ?? false, true)
        XCTAssertEqual((event.objectIdentity["subsystem"] as? String) ?? "", "com.apple.securityd")
    }

    func testMissingTimestampThrows() {
        var raw = validRawEntry()
        raw.removeValue(forKey: "timestamp")
        XCTAssertThrowsError(try sut.normalize(raw: raw)) { error in
            guard case OSLogNormalizerError.missingRequiredField = error else {
                return XCTFail("Expected missingRequiredField, got \(error)")
            }
        }
    }

    func testEventIdGeneratedWhenMissing() throws {
        var raw = validRawEntry()
        raw.removeValue(forKey: "event_id")
        let event = try sut.normalize(raw: raw)
        XCTAssertFalse(event.eventId.isEmpty)
    }

    func testEventSourceCannotBeOverridden() throws {
        var raw = validRawEntry()
        raw["event_source"] = "Not OSLog"
        let event = try sut.normalize(raw: raw)
        XCTAssertEqual(event.eventSource, "OSLog")
    }

    func testMissingOptionalFieldsDefaultGracefully() throws {
        let raw: [String: Any] = ["timestamp": "2026-11-27T12:00:00Z"]
        let event = try sut.normalize(raw: raw)
        XCTAssertEqual(event.eventSource, "OSLog")
        XCTAssertEqual(event.processIdentity as NSDictionary, [:])
        XCTAssertEqual(event.objectIdentity as NSDictionary, [:])
    }
}
