## YYYY-MM-DD - Expensive SLOAD in Loop Conditions
**Learning:** Using OpenZeppelin's `Counters.current()` directly inside a loop condition causes an implicit, expensive O(n) SLOAD operation because it reads from storage on every iteration.
**Action:** Always cache the counter's value into a local memory variable before the loop to reduce it to a single O(1) read, saving roughly 100 gas per iteration.
