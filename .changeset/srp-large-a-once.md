---
'amazon-cognito-identity-js': patch
---

SRP sign-in computes `A` once. `AuthenticationHelper.getLargeAValue` now caches the in-flight calculation, so the call made right after the constructor reuses the constructor's precompute instead of running the 3072-bit `modPow` a second time.
