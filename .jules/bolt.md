## 2024-06-05 - Gas Optimization: Caching State Variables in Loops
**Learning:** Using OpenZeppelin's Counters.current() directly inside a loop condition causes an implicit, expensive O(n) SLOAD operation.
**Action:** Always cache the counter's value into a local memory variable before the loop to reduce it to a single O(1) read.
