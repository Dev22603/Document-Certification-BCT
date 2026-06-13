## 2024-06-13 - Cache OpenZeppelin Counters in Loops
**Learning:** Using OpenZeppelin's `Counters.current()` inside a loop condition causes an expensive O(n) SLOAD operation on every iteration.
**Action:** Always cache the counter's value into a local memory variable before loops to reduce it to a single O(1) read.
