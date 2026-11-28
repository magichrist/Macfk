// BufferBench — measures BoundedEventBuffer throughput and bounded memory
// under burst load. Run with: swift build --target BufferBench && .build/debug/BufferBench
import Dispatch
import Foundation
import EndpointSecurityCollector

let capacity = 10_000
let iterations = 1_000_000
let buffer = BoundedEventBuffer<Int>(capacity: capacity)
var callbackDrops = 0
buffer.onBackpressure = { _ in callbackDrops += 1 }

let start = DispatchTime.now()
var localDropped = 0
for i in 0..<iterations {
    if !buffer.offer(i) {
        localDropped += 1
    }
}
let end = DispatchTime.now()
let elapsed = Double(end.uptimeNanoseconds - start.uptimeNanoseconds) / 1_000_000_000

print("BoundedEventBuffer benchmark")
print("  capacity:     \(capacity)")
print("  iterations:   \(iterations)")
print("  dropped:      \(localDropped) (buffer droppedTotal: \(buffer.droppedTotal))")
print("  peak count:   \(buffer.peakCount) (capacity \(capacity))")
print("  bounded:      \(buffer.peakCount <= capacity)")
print("  elapsed:      \(String(format: "%.3f", elapsed)) s")
print("  throughput:   \(String(format: "%.0f", Double(iterations) / elapsed)) events/s")
