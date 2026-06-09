## 2024-06-09 - Loop Condition SLOAD Optimization
**Learning:** Using OpenZeppelin's `Counters.current()` directly inside a loop condition in Solidity causes an implicit, expensive O(n) SLOAD operation per iteration.
**Action:** Always cache the counter's value into a local memory variable before the loop to reduce it to a single O(1) read, saving ~100 gas per iteration.
