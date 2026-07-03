## YYYY-MM-DD - Caching Storage Reads in Loop Conditions
**Learning:** Using OpenZeppelin's `Counters.current()` directly inside a loop condition causes an implicit, expensive O(n) SLOAD operation, acting as a significant performance bottleneck.
**Action:** Always cache the counter's value into a local memory variable before the loop to reduce it to a single O(1) read.
