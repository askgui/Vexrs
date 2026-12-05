# vexrs-policy

Declarative `.proto` access policy model and static verifier for [Vexrs](https://github.com/askgui/Vexrs):

- Decodes `vexrs.policy.v1` extensions (`50100..=50102`) directly from raw `FileDescriptorSet` bytes.
- Verifies static invariants **I1–I9** and **I11–I13** (missing policies, `UNSPECIFIED` enums, forbidden request scope fields up to `scan_depth`, `target` justification rules, and streaming idempotency).
- Generates policy matrices (`text`, `markdown`, `json`) and runs offline decision explanations (`explain`).
