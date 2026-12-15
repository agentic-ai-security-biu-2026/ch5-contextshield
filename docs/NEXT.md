# Plan from 16 Dec (deadline 22 Dec, 23:59)

State on 15 Dec: seven layers + replay budget, lean errors, canary decoy and circuit breaker, all merged to main
(private repo). 20-configuration evidence matrix: nothing leaks with all layers on, 14 of 15 attacks leak with all off.

## Decide with the team (16 Dec)
1. Team name and slug (public repo `ch5-<team-slug>`), who records the demo.
2. Which OWASP gaps to close, if any (ASI06 memory/context, ASI04 supply chain, ASI09 trust). Rule: skip anything that adds more code than it earns.
3. Olive: lean no. Needs mentor answer on prior work and a licence check first.
4. CaMeL-style flow layer: only if it stays small (one rule: text from tool results cannot become tool arguments) and gets its own probe.
5. Builder agent: skipped (expensive, uncertain value).
6. Real Nebius model instead of the mock for the demo? (mock stays the test default)

## Do
- Ask a mentor: may a viewer/dashboard outside the system be used, and is prior own work (Olive) allowed?
- README placeholders, public repo, Apache-2.0 LICENSE, tag `submission-v1`.
- Demo script (5-7 min): baseline leaks -> all on blocks -> turn one layer off, another still blocks -> arena replay -> canary + breaker.
- Dry run on a clean machine; check the demo link opens.
- Deck: it is a public artifact; republish only after re-reading its current version.
