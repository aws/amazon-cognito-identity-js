---
'amazon-cognito-identity-js': patch
---

Outside a browser, a sign-in or sign-up that's waiting for the next step is now kept in the instance's storage, the same way `forRequest` already does on the server entry. Browsers still keep it in sessionStorage.
