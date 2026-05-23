## 2024-05-24 - Avoid O(N) loops in Solidity `view` functions
**Learning:** O(N) loops in Solidity `view` functions used for analytics (like `revokedCertificates`) can cause RPC timeouts when datasets grow large, even if they don't consume gas.
**Action:** Always prefer caching aggregate metrics in O(1) state variables (e.g. `_revokedCount`) that are updated during state-changing transactions, instead of calculating them on the fly.
