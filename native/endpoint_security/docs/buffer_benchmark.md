# BoundedEventBuffer benchmark record (T-09-04)

**Track:** agent-09 (Native macOS Engineering)
**Code:** `native/endpoint_security/Sources/EndpointSecurityCollector/BoundedEventBuffer.swift`
**Target:** `BufferBench` (`native/endpoint_security/Sources/BufferBench/main.swift`)
**Method:** burst of 1,000,000 `offer()` calls against a buffer of capacity 10,000; every drop counted via `droppedTotal` and the `onBackpressure` callback; peak resident count observed as proof of bounded memory.
**Host:** developer macOS (Apple Silicon), debug build — indicative numbers only, not a production sizing.

| Measure | Value |
|---|---|
| capacity | 10,000 events |
| iterations offered | 1,000,000 |
| events dropped | 990,000 |
| peak resident count | 10,000 (== capacity) |
| bounded memory | true (peak <= capacity) |
| elapsed | 1.679 s |
| throughput | ~595,584 events/s |
| drops reported | every drop notified via `onBackpressure` (zero silent loss) |

**Interpretation:** under sustained burst the buffer never exceeds its capacity, so memory is bounded by `capacity * event size`; every discarded event is counted and surfaced through the backpressure callback, satisfying T-09-04's "dropped events counted; bounded memory" acceptance. Throughput is measured in a debug build on a dev host; release-build numbers will be higher and must be re-measured on target hardware before deployment (docs/First.md §8.3: resource usage measurement).
