import XCTest
@testable import EndpointSecurityCollector

final class BoundedEventBufferTests: XCTestCase {
    func testOfferUpToCapacityKeepsAllEvents() {
        let buffer = BoundedEventBuffer<Int>(capacity: 5)
        var backpressureDrops = 0
        buffer.onBackpressure = { _ in backpressureDrops += 1 }

        for i in 0..<5 {
            XCTAssertTrue(buffer.offer(i))
        }
        XCTAssertEqual(buffer.count, 5)
        XCTAssertEqual(buffer.peakCount, 5)
        XCTAssertEqual(buffer.droppedTotal, 0)
        XCTAssertEqual(backpressureDrops, 0)
    }

    func testBeyondCapacityDropsOldestAndStaysBounded() {
        let buffer = BoundedEventBuffer<Int>(capacity: 3)
        var drops: [Int] = []
        buffer.onBackpressure = { drops.append($0) }

        for i in 0..<10 {
            buffer.offer(i)
        }
        // Memory stays bounded: exactly capacity events resident.
        XCTAssertEqual(buffer.count, 3)
        XCTAssertEqual(buffer.peakCount, 3)
        // 7 events dropped, every drop reported via backpressure.
        XCTAssertEqual(buffer.droppedTotal, 7)
        XCTAssertEqual(drops, [1, 2, 3, 4, 5, 6, 7])
        // Drop-oldest: the three most recent events remain.
        XCTAssertEqual(buffer.poll(), 7)
        XCTAssertEqual(buffer.poll(), 8)
        XCTAssertEqual(buffer.poll(), 9)
        XCTAssertNil(buffer.poll())
    }

    func testBackpressureCallbackFiresOnEveryDrop() {
        let buffer = BoundedEventBuffer<String>(capacity: 2)
        var callbackCount = 0
        buffer.onBackpressure = { _ in callbackCount += 1 }

        buffer.offer("a")
        buffer.offer("b")
        buffer.offer("c")   // drops "a"
        buffer.offer("d")   // drops "b"
        buffer.offer("e")   // drops "c"

        XCTAssertEqual(callbackCount, 3)
        XCTAssertEqual(buffer.droppedTotal, 3)
        XCTAssertEqual(buffer.count, 2)
    }

    func testResetClearsBufferAndCounters() {
        let buffer = BoundedEventBuffer<Int>(capacity: 4)
        buffer.offer(1)
        buffer.offer(2)
        buffer.offer(3)   // drops 1
        buffer.reset()
        XCTAssertEqual(buffer.count, 0)
        XCTAssertEqual(buffer.droppedTotal, 0)
        XCTAssertEqual(buffer.peakCount, 0)
        XCTAssertNil(buffer.poll())
        // Buffer still usable after reset.
        XCTAssertTrue(buffer.offer(9))
        XCTAssertEqual(buffer.poll(), 9)
    }
}
