# Open questions

- **Whether the host port and socket links move with the relay.** They are carried by the same code today, but which port a program may reach is the caller's grant. The owner decides at step 1. (From ADR 0001.)
- **Whether the command reads secrets from the system's keychain** as well as from the environment. Decided when a person needs it. (From ADR 0001.)
