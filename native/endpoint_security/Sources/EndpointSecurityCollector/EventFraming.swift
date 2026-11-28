/// Local event delivery framing for the Swift→Python transport.
///
/// Wire format (big-endian, length-prefixed JSON):
///   [4 bytes: UInt32 payload length][payload: UTF-8 JSON]
///
/// A frame is complete once the full payload has been received. Frames larger
/// than maxFrameSize are rejected so memory stays bounded under queue pressure
/// (see T-09-04 for the bounded buffer that sits below this layer).
///
/// The framing is symmetric: the Python-side consumer (native/endpoint_security/Python/)
/// decodes the exact same format and validates every event against the shared
/// MacSOC Event contract (schemas/event.schema.json / core.contracts.Event).
import Foundation

/// Errors thrown by the framing layer.
public enum EventFramingError: Error, Sendable, Equatable {
    case oversizedFrame(Int, max: Int)
}

/// Encodes dictionaries (or MacSOCTypedEvent values) into length-prefixed
/// frames ready for delivery over a local socket.
public final class EventEncoder: Sendable {
    public let maxFrameSize: Int

    public init(maxFrameSize: Int = 16 * 1024 * 1024) {
        self.maxFrameSize = maxFrameSize
    }

    /// Encodes a plist-compatible dictionary into one frame.
    public func encode(dictionary: [String: Any]) throws -> Data {
        let payload = try JSONSerialization.data(withJSONObject: dictionary)
        guard payload.count <= maxFrameSize else {
            throw EventFramingError.oversizedFrame(payload.count, max: maxFrameSize)
        }
        var length = UInt32(payload.count).bigEndian
        var frame = Data(bytes: &length, count: 4)
        frame.append(payload)
        return frame
    }

    /// Encodes a typed event into one frame (dictionary form).
    public func encode(event: MacSOCTypedEvent) throws -> Data {
        try encode(dictionary: event.dictionary)
    }
}

/// Incremental frame parser. Feed arbitrary byte chunks (as they arrive from
/// the socket) and receive complete frames. Not thread-safe: a single delivery
/// queue must serialize `feed` calls, which is also the natural backpressure
/// point.
public final class FrameParser: Sendable {
    public let maxFrameSize: Int
    /// Bytes currently buffered awaiting a complete frame — the backpressure
    /// signal monitored by the transport loop.
    public private(set) var bufferedBytes: Int = 0
    public private(set) var framesEmitted: Int = 0
    public private(set) var framesRejected: Int = 0

    private var buffer = Data()
    private var expectedPayload: Int? = nil

    public init(maxFrameSize: Int = 16 * 1024 * 1024) {
        self.maxFrameSize = maxFrameSize
    }

    /// Feed raw bytes and return any completed frames.
    public func feed(_ data: Data) throws -> [Data] {
        buffer.append(data)
        bufferedBytes = buffer.count
        var frames: [Data] = []
        while true {
            if expectedPayload == nil {
                guard buffer.count >= 4 else { break }
                // First 4 bytes hold the big-endian payload length.
                let length: UInt32 = buffer.withUnsafeBytes { $0.load(fromByteOffset: 0, as: UInt32.self) }
                expectedPayload = Int(length.bigEndian)
                buffer.removeSubrange(0..<4)
            }
            guard let expected = expectedPayload else { break }
            guard expected <= maxFrameSize else {
                framesRejected += 1
                // Drop everything buffered so memory stays bounded and the next
                // frame is parsed from a clean state.
                buffer.removeAll(keepingCapacity: true)
                expectedPayload = nil
                bufferedBytes = 0
                throw EventFramingError.oversizedFrame(expected, max: maxFrameSize)
            }
            guard buffer.count >= expected else { break }
            let payload = buffer.subdata(in: 0..<expected)
            buffer.removeSubrange(0..<expected)
            bufferedBytes = buffer.count
            expectedPayload = nil
            framesEmitted += 1
            frames.append(payload)
        }
        return frames
    }

    public func reset() {
        buffer.removeAll(keepingCapacity: true)
        expectedPayload = nil
        bufferedBytes = 0
    }
}
