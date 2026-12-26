# ADR chrysopoet/spile/2yk6: Authorize composed lookups at the relay boundary

## Context

On 2026-12-26 the composed read fixture needed a host-controlled lookup with no alternate route. A request identifier is for correlation and cannot authorize a destination.

## Decision

Offer a one-shot HTTPS metadata lookup from the relay library. The trusted caller supplies rules, an exact host and the name of a bound credential. The adapter checks both grants before opening a connection, verifies TLS and issues a HEAD request. Return only scoped numeric identifiers and a status. Never follow a redirect or retry implicitly.

## Consequences

The host can compare direct and composed lookups against the same local origin. A response body or header could reflect a credential, so neither is returned. Callers that need a response body must use a separate interface. The general proxy remains available for cooperating clients. Importing an orchestration product here would break the relay's independence.
