## 2024-06-03 - Hidden SLOADs in Loops
**Learning:** Using `Counters.current()` directly inside a `for` loop condition in Solidity causes a state read (`SLOAD`) and an internal function call on every iteration, leading to massive gas usage in loops.
**Action:** Always cache the value of state variables (or wrappers like `Counters.current()`) in a local memory variable before entering a loop to save ~100 gas per iteration.
