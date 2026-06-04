## 2024-05-24 - Hidden O(n) SLOAD Cost in Counters.current()
**Learning:** Using OpenZeppelin's `Counters.current()` directly within a `for` loop condition evaluates to an `SLOAD` operation on every iteration. This hidden O(n) storage read can cause massive gas bloat and potential out-of-gas errors as the collection grows.
**Action:** Always cache state variables like `_tokenIds.current()` into a local memory variable before a loop to replace `O(n)` storage reads with a single `O(1)` read.
