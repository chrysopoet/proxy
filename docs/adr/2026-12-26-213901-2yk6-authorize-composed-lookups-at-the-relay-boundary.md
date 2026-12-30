+++
id = "chrysopoet/spile/2yk6"
area = "interfaces"
needs = ["chrysopoet/spile/d4ka"]

[[claim]]
id = "c1"
text = "A composed lookup identifies the operation, contacts only the granted origin and returns no credential."
check = "test crates/spile-testkit/tests/operations.rs::composed_lookup"

[[claim]]
id = "c2"
text = "An attempted read with no final response prevents pure reuse and is never dispatched on resume."
check = "test crates/spile-testkit/tests/operations.rs::disconnect_and_resume"

[[claim]]
id = "c3"
text = "A changed client image, wrong endpoint, write or different operation cannot use a pinned metadata grant."
check = "test crates/spile-testkit/tests/operations.rs::pinned_request"

[[claim]]
id = "c4"
text = "Inspection can deny a valid read but cannot widen a grant or leak a diagnostic."
check = "test crates/spile-testkit/tests/operations.rs::narrow_only"

[[claim]]
id = "c5"
text = "Offline replay identifies the effective source line, shadowed matches and newly permitted traced destinations."
check = "test crates/spile-toml/tests/preview.rs::replay"

[[claim]]
id = "c6"
text = "A redirect, changed port or policy revision and revocation cannot send a credential to a second listener."
check = "test crates/spile-testkit/tests/operations.rs::destination_scope"

[[claim]]
id = "c7"
text = "Required CONNECT routing correlates redacted tunnel outcomes and cannot fall back to a direct connection."
check = "test crates/spile-testkit/tests/operations.rs::proxy_route"
+++
# Authorize composed lookups at the relay boundary

## Context

On 2026-12-26 the composed read fixture needed a host-controlled lookup with no alternate route. A request identifier is for correlation and cannot authorize a destination.

## Current State

Offer a one-shot HTTPS metadata lookup from the relay library. The trusted caller supplies rules, an exact host and the name of a bound credential. The adapter checks both grants before opening a connection, verifies TLS and issues a HEAD request. Return only scoped numeric identifiers and a status. Never follow a redirect or retry implicitly.

## Consequences

The host can compare direct and composed lookups against the same local origin. A response body or header could reflect a credential, so neither is returned. Callers that need a response body must use a separate interface. The general proxy remains available for cooperating clients. Importing an orchestration product here would break the relay's independence.
