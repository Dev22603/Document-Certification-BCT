## 2026-05-22 - Solidity Loop Bound Caching Optimization
**Learning:** In Solidity, calling state functions like `Counters.current()` inside a loop condition incurs repeated SLOAD and CALL operations, drastically increasing gas costs linearly with the loop size. This codebase handles iterating over tokens where caching bounds offers immediate gas savings.
**Action:** When working on this or similar Solidity contracts, always check for loop bounds based on state variables and cache them locally prior to iteration if the loop body does not mutate that state.
