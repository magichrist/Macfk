import XCTest
@testable import EndpointSecurityCollector

final class EventNormalizerTests: XCTestCase {
    var sut: EventNormalizer!

    override func setUp() {
        super.setUp()
        sut = EventNormalizer()
    }

    override func tearDown() {
        sut = nil
        super.tearDown()
    }

    private func validRawEvent() -> [String: Any] {
        [
            "event_id": "evt-001",
            "timestamp": "2026-11-27T12:00:00Z",
            "event_type": "process_exec",
            "process_identity": [
                "pid": 4242,
                "start_time": "2026-11-27T11:59:00Z",
                "name": "bash",
                "path": "/bin/bash",
                "uid": 501,
            ],
            "user_identity": ["uid": 501, "username": "alice"],
            "object_identity": ["path": "/tmp/script.sh"],
            "raw_evidence_reference": "evidence-ref-1",
        ]
    }

    func testNormalizeProcessExecEvent() throws {
        let event = try sut.normalize(raw: validRawEvent())

        XCTAssertEqual(event.eventId, "evt-001")
        XCTAssertEqual(event.timestamp, "2026-11-27T12:00:00Z")
        XCTAssertEqual(event.eventType, "process_exec")
        // The collector always stamps its own source; input cannot override it.
        XCTAssertEqual(event.eventSource, "Endpoint Security")
        XCTAssertEqual(event.processIdentity["pid"] as? Int, 4242)
        XCTAssertEqual(event.processIdentity["name"] as? String, "bash")
        XCTAssertEqual(event.processIdentity["path"] as? String, "/bin/bash")
        XCTAssertEqual(event.processIdentity["uid"] as? Int, 501)
        XCTAssertEqual(event.userIdentity["username"] as? String, "alice")
        XCTAssertEqual(event.objectIdentity["path"] as? String, "/tmp/script.sh")
        XCTAssertEqual(event.rawEvidenceReference, "evidence-ref-1")
        XCTAssertTrue(event.timestamp.hasSuffix("Z"))
        XCTAssertTrue(event.isPlistCompatible)

        // The dictionary must survive JSON serialization for delivery to Python.
        let data = try JSONSerialization.data(withJSONObject: event.dictionary)
        let decoded = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(decoded["event_id"] as? String, "evt-001")
        XCTAssertEqual(decoded["event_source"] as? String, "Endpoint Security")
        let pid = try XCTUnwrap(decoded["process_identity"] as? [String: Any])["pid"] as? Int
        XCTAssertEqual(pid, 4242)
    }

    func testNormalizeMountEvent() throws {
        var raw = validRawEvent()
        raw["event_id"] = "evt-002"
        raw["event_type"] = "mount"
        raw["object_identity"] = ["path": "/Volumes/External"]

        let event = try sut.normalize(raw: raw)
        XCTAssertEqual(event.eventType, "mount")
        XCTAssertEqual(event.objectIdentity["path"] as? String, "/Volumes/External")
    }

    func testNormalizeAuthObservedEvent() throws {
        var raw = validRawEvent()
        raw["event_id"] = "evt-003"
        raw["event_type"] = "auth_observed"
        raw["process_identity"] = ["pid": 999]

        let event = try sut.normalize(raw: raw)
        XCTAssertEqual(event.eventType, "auth_observed")
        XCTAssertEqual(event.processIdentity["pid"] as? Int, 999)
    }

    func testNormalizeMissingProcessIdentityDefaults() throws {
        var raw = validRawEvent()
        raw.removeValue(forKey: "process_identity")
        // Without a pid, PID reuse cannot be disambiguated: hard failure.
        XCTAssertThrowsError(try sut.normalize(raw: raw)) { error in
            guard case EventNormalizerError.missingRequiredField = error else {
                return XCTFail("Expected missingRequiredField, got \(error)")
            }
        }
    }

    func testNormalizeMissingRequiredFields() {
        var raw = validRawEvent()
        raw.removeValue(forKey: "event_id")
        XCTAssertThrowsError(try sut.normalize(raw: raw))

        raw = validRawEvent()
        raw.removeValue(forKey: "timestamp")
        XCTAssertThrowsError(try sut.normalize(raw: raw))

        raw = validRawEvent()
        raw.removeValue(forKey: "event_type")
        XCTAssertThrowsError(try sut.normalize(raw: raw))
    }

    func testNormalizePidCoercedFromNumericTypes() throws {
        for pidValue: Any in [Int32(1234), UInt32(5678), Double(91011.0)] {
            var raw = validRawEvent()
            raw["event_id"] = "evt-coerce"
            raw["process_identity"] = ["pid": pidValue]
            let event = try sut.normalize(raw: raw)
            XCTAssertEqual(event.processIdentity["pid"] as? Int, Int(truncating: pidValue as! NSNumber))
        }
    }

    func testNormalizeEventSourceCannotBeOverridden() throws {
        var raw = validRawEvent()
        raw["event_source"] = "Not Endpoint Security"
        let event = try sut.normalize(raw: raw)
        XCTAssertEqual(event.eventSource, "Endpoint Security")
    }
}

final class ESClientTests: XCTestCase {
    func testClientIsNotificationOnly() {
        // No flags API exists in Endpoint Security; notification-only behavior
        // is enforced by subscribing to NOTIFY event types only and never
        // calling any es_respond_* API (none are referenced in this target).
        XCTAssertTrue(ESClient.notificationOnly)
    }
}
