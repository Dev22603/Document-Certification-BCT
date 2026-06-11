## 2026-06-11 - Loop Condition SLOAD Bottleneck
**Learning:** Using OpenZeppelin's `Counters.current()` directly inside a loop condition causes an implicit, expensive O(n) SLOAD operation because the state variable is read on every iteration.
**Action:** Always cache the counter's value into a local memory variable before the loop to reduce it to a single O(1) read.
