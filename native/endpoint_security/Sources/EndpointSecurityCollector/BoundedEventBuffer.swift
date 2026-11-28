/// Thread-safe bounded FIFO buffer of events with observable backpressure.
///
/// Offers are accepted until capacity is reached; further offers drop the
/// oldest event (drop-oldest policy) so memory usage stays bounded under
/// queue pressure. Every drop increments `droppedTotal` and notifies
/// `onBackpressure` — event loss is observable, never silent. This is the
/// layer below the framed transport (T-09-03) when the Swift collector
/// produces events faster than the socket drains them.
///
/// All access is guarded by a lock, so the buffer is safe to use from
/// multiple threads and queues without `async`/`await`.
import Foundation

public final class BoundedEventBuffer<Element: Sendable> {
    /// Maximum number of events held in memory.
    public let capacity: Int

    /// Current number of buffered events (always <= capacity).
    public private(set) var count: Int = 0

    /// Total events dropped since creation (event-loss signal).
    public private(set) var droppedTotal: Int = 0

    /// Maximum count observed since creation (bounded-memory proof).
    public private(set) var peakCount: Int = 0

    /// Invoked on every drop with the cumulative drop count. Called outside
    /// the buffer lock to avoid reentrancy.
    public var onBackpressure: ((_ droppedTotal: Int) -> Void)?

    private let lock = NSLock()
    private var buffer: [Element] = []

    public init(capacity: Int) {
        precondition(capacity > 0, "buffer capacity must be positive")
        self.capacity = capacity
    }

    /// Offers an event. Returns true when enqueued, false when dropped
    /// because the buffer is full (oldest event is discarded).
    @discardableResult
    public func offer(_ element: Element) -> Bool {
        lock.lock()
        let (enqueued, callback, total): (Bool, ((Int) -> Void)?, Int)
        if buffer.count >= capacity {
            // Drop oldest: retain the latest events, keep memory bounded.
            buffer.removeFirst()
            buffer.append(element)
            droppedTotal += 1
            enqueued = false
            callback = onBackpressure
            total = droppedTotal
        } else {
            buffer.append(element)
            count = buffer.count
            peakCount = max(peakCount, count)
            enqueued = true
            callback = nil
            total = 0
        }
        lock.unlock()
        callback?(total)
        return enqueued
    }

    /// Removes and returns the oldest event, or nil when empty.
    public func poll() -> Element? {
        lock.lock()
        let element = buffer.isEmpty ? nil : buffer.removeFirst()
        if let element {
            count = buffer.count
        }
        lock.unlock()
        return element
    }

    public func reset() {
        lock.lock()
        buffer.removeAll(keepingCapacity: true)
        count = 0
        droppedTotal = 0
        peakCount = 0
        lock.unlock()
    }
}
