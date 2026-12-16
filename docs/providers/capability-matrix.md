# Provider capability verification

The adapters below call endpoints that were selected from each provider's official documentation.
This file records what was consulted and what is deliberately not implemented, so a later change
can tell "the provider moved" from "we never supported it".

| Adapter | Validation endpoint | Also implemented | Not implemented (declared `not_exposed`) |
|---|---|---|---|
| openai | `GET /v1/models` | usage via `/v1/organization/usage/completions` (admin scope), rate limits from headers | quota, account identity, billing endpoint |
| deepseek | `GET /models` | balance via `GET /user/balance` | usage, billing, rate limits |
| nvidia | `GET /v1/models` on `integrate.api.nvidia.com` | rate limits from headers | usage, quota, billing, identity |
| github | `GET /user` | rate limits via `GET /rate_limit`, identity from the login | usage and billing (both scope-gated, reported as `NeedsPermission` when refused) |
| cloudflare | `GET /client/v4/user/tokens/verify` | rate limits from headers | usage analytics (the GraphQL API needs a query this release does not implement) |
| generic | profile-supplied path | rate limits from headers | everything else |

Verification status: the endpoint shapes were checked against provider documentation while writing
the adapters, and the adapters are tested against recorded fixtures rather than live calls. **A
release that ships an adapter should re-check these endpoints against the provider's current
documentation**, because a moved endpoint degrades to `Unreachable`/`NotFound` rather than to a
wrong answer, and a provider can change scopes without changing the URL.
