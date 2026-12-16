---
"amazon-cognito-identity-js": minor
---

Passkey MFA: `updateMFAPreference` takes `webauthn: 'ENABLED' | 'DISABLED'` and sends the user's other MFA methods in the same request, as Cognito requires. `fetchMFAPreference` reports `'WEB_AUTHN'` in `enabled` when passkey MFA is on.
