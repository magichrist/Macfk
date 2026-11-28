import XCTest
@testable import EndpointSecurityCollector

final class EventFramingTests: XCTestCase {
    func testRoundTripEncodedEvent() throws {
        let encoder = EventEncoder()
        let event = MacSOCTypedEvent(
            eventId: "evt-frame-1",
            timestamp: "2026-11-27T12:00:00Z",
            eventType: "process_exec",
            processIdentity: ["pid": 4242, "name": "bash"],
            objectIdentity: ["path": "/bin/bash"]
        )
        let frame = try encoder.encode(event: event)

        // Frame starts with a 4-byte big-endian length.
        let length: UInt32 = frame.withUnsafeBytes { $0.load(fromByteOffset: 0, as: UInt32.self) }
        XCTAssertEqual(Int(length.bigEndian), frame.count - 4)

        let parser = FrameParser()
        let frames = try parser.feed(frame)
        XCTAssertEqual(frames.count, 1)
        XCTAssertEqual(frames[0], frame.subdata(in: 4..<frame.count))
        XCTAssertEqual(parser.framesEmitted, 1)
        XCTAssertEqual(parser.framesRejected, 0)
        XCTAssertEqual(parser.bufferedBytes, 0)
    }

    func testFragmentedDeliveryReassembles() throws {
        let encoder = EventEncoder()
        let frame = try encoder.encode(dictionary: [
            "event_id": "evt-frag", "timestamp": "2026-11-27T12:00:00Z",
            "event_type": "file_modified",
            "process_identity": ["pid": 1],
        ])

        let parser = FrameParser()
        var emitted: [Data] = []
        // Feed one byte at a time: nothing complete until the last byte.
        for i in 0..<frame.count {
            let pieces = try parser.feed(frame.subdata(in: i..<i + 1))
            if i < frame.count - 1 {
                XCTAssertTrue(pieces.isEmpty, "no complete frame before the final byte")
            } else {
                emitted += pieces
            }
        }
        XCTAssertEqual(emitted.count, 1)
        XCTAssertEqual(emitted[0], frame.subdata(in: 4..<frame.count))
    }

    func testMultipleFramesInOneFeed() throws {
        let encoder = EventEncoder()
        let frame1 = try encoder.encode(dictionary: ["event_id": "a", "timestamp": "2026-11-27T12:00:00Z", "event_type": "mount", "process_identity": ["pid": 1]])
        let frame2 = try encoder.encode(dictionary: ["event_id": "b", "timestamp": "2026-11-27T12:00:00Z", "event_type": "process_exec", "process_identity": ["pid": 2]])

        let parser = FrameParser()
        let frames = try parser.feed(frame1 + frame2)
        XCTAssertEqual(frames.count, 2)
        XCTAssertEqual(frames[0], frame1.subdata(in: 4..<frame1.count))
        XCTAssertEqual(frames[1], frame2.subdata(in: 4..<frame2.count))
        XCTAssertEqual(parser.framesEmitted, 2)
    }

    func testOversizedFrameIsRejectedAndBufferStaysBounded() throws {
        let parser = FrameParser(maxFrameSize: 100)
        // Header claims a payload far beyond the limit.
        var tooBig = UInt32(10_000_000).bigEndian
        let header = Data(bytes: &tooBig, count: 4)
        let junk = Data(repeating: 0, count: 50)

        XCTAssertThrowsError(try parser.feed(header + junk)) { error in
            guard case EventFramingError.oversizedFrame(let got, let max) = error else {
                return XCTFail("expected oversizedFrame, got \(error)")
            }
            XCTAssertEqual(got, 10_000_000)
            XCTAssertEqual(max, 100)
        }
        XCTAssertEqual(parser.framesRejected, 1)
        // After rejection the partial frame state is reset: nothing lingers.
        XCTAssertEqual(parser.bufferedBytes, 0)
        // A subsequent well-formed frame still parses (payload must fit the
        // same 100-byte limit).
        let encoder = EventEncoder()
        let ok = try encoder.encode(dictionary: ["event_id": "ok", "timestamp": "t", "event_type": "m", "process_identity": ["pid": 1]])
        let frames = try parser.feed(ok)
        XCTAssertEqual(frames.count, 1)
        XCTAssertEqual(parser.bufferedBytes, 0)
    }
}
