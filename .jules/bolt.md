## YYYY-MM-DD - Cache OpenZeppelin Counters.current() in loops
**Learning:** Using OpenZeppelin's `Counters.current()` directly inside a loop condition causes an implicit, expensive O(n) SLOAD operation because `current()` reads from storage on every iteration.
**Action:** Always cache the counter's value into a local memory variable before the loop to reduce it to a single O(1) read, saving ~100 gas per iteration.
