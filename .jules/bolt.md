## YYYY-MM-DD - Loop Condition SLOAD Optimization
**Learning:** Using `Counters.current()` inside a loop condition in Solidity causes an implicit, expensive O(n) SLOAD operation because it reads from storage on every iteration.
**Action:** Always cache the counter's value into a local memory variable before the loop to reduce it to a single O(1) read.
