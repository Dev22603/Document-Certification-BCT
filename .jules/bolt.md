## YYYY-MM-DD - Optimize SLOAD in Loop Conditions
**Learning:** Using OpenZeppelin Counters.current() directly inside a loop condition causes an implicit, expensive O(n) SLOAD operation.
**Action:** Always cache the counters value into a local memory variable before the loop to reduce it to a single O(1) read.
