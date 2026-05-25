## 2024-03-21 - Caching Storage Variables in Loops
**Learning:** In Solidity, reading storage variables inside loop conditions (e.g., `i <= _tokenIds.current()`) is an anti-pattern. This causes an SLOAD operation on every iteration, leading to O(N) gas costs.
**Action:** Always cache storage variables to local memory variables before the loop. This reduces gas cost significantly, performing a single SLOAD operation before the loop instead of multiple SLOAD operations during execution.
