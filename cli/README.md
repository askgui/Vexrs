# vexrs-cli

> **Pre-release (`0.1.0`).** The API is unstable and may change without notice until `v1.0`. See the [repository](https://github.com/askgui/Vexrs).

Command-line interface (`vexrs`) for [Vexrs](https://github.com/askgui/Vexrs):

- `vexrs check`: verify `.proto` policy invariants offline (`--report`, `--format`, `--strict-package`, `--scan-depth`).
- `vexrs diff`: PR policy gate comparing `.proto` descriptors and Cedar policies across directories, `.bin` baselines, or git refs (`--base-ref`, `--engine cedar`, `--waivers`, `--lang`, `--format markdown|json|text`).
- `vexrs loadtest`: policy-aware load testing (`init`, `plan`, `run`) over gRPC and gRPC-Web.
- `vexrs explain <Service/Method>`: simulate policy decisions offline without starting a server.
- `vexrs doctor`: inspect `protoc`, `buf`, Rust, and Node/pnpm tooling.
- `vexrs new app|service` & `vexrs gen`: scaffold projects/services and compile descriptors or TypeScript bindings.
