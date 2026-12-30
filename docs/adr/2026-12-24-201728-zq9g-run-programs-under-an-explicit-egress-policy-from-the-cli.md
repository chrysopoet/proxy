+++
id = "chrysopoet/spile/zq9g"
area = "quality"

[[claim]]
id = "c1"
text = "CLI fixtures cover allowed and denied destinations, malformed policy and consistency between help, schema and exit codes."
check = "test crates/spile-cli/tests/command.rs::command_contract"
+++
# Run programs under an explicit egress policy from the CLI

## Context

The work on “The command: spile run, with its schema and help” needs a clear condition for completion.

## Current State

Exercise the command through the same policy and result contract as the library.

## Consequences

CLI fixtures cover allowed and denied destinations, malformed policy and consistency between help, schema and exit codes.
