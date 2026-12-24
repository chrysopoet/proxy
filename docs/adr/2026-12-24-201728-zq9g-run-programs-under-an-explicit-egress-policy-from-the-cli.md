# ADR chrysopoet/spile/zq9g: Run programs under an explicit egress policy from the CLI

## Context

The work on “The command: spile run, with its schema and help” needs a clear condition for completion.

## Decision

Exercise the command through the same policy and result contract as the library.

## Consequences

CLI fixtures cover allowed and denied destinations, malformed policy and consistency between help, schema and exit codes.
