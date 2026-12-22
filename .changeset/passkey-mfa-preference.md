---
"amazon-cognito-identity-js": minor
---

Passkey MFA: `updateMFAPreference` takes `webauthn: 'ENABLED' | 'DISABLED'` and sends the user's other MFA methods in the same request, as Cognito requires. `fetchMFAPreference` reports it as `webauthn: 'ENABLED'` or `'DISABLED'`, and `enabled` is unchanged.
