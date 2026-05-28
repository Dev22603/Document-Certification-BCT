## 2024-05-24 - O(N) Loop in Analytics
**Learning:** Looping over mappings in Solidity contracts for analytics (like counting revoked certificates) is an anti-pattern. As the number of tokens grows, this O(N) operation will consume increasing gas and can eventually exceed the block gas limit, causing the transaction to fail.
**Action:** Always use an O(1) state variable to cache analytics counts and update the cache during state-changing operations instead of calculating it dynamically via loops.
