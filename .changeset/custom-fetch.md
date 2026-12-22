---
'amazon-cognito-identity-js': minor
---

A `fetch` option in the config sends every Cognito request through your own function instead of the global `fetch`, for example to add `credentials: 'include'` for a backend on another origin.
