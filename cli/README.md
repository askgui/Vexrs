# vexrs-cli

> **Pré-lançamento (`0.0.x`).** Esta versão reserva o nome do crate. A API é instável e
> pode mudar sem aviso até a `v1.0`. Veja o [repositório](https://github.com/askgui/Vexrs).

Command-line interface (`vexrs`) for [Vexrs](https://github.com/askgui/Vexrs):

- `vexrs check`: verify `.proto` policy invariants offline (`--report`, `--format`, `--strict-package`, `--scan-depth`).
- `vexrs diff`: PR policy gate comparing `.proto` descriptors and Cedar policies across directories, `.bin` baselines, or git refs (`--base-ref`, `--engine cedar`, `--waivers`, `--lang`, `--format markdown|json|text`).
- `vexrs explain <Service/Method>`: simulate policy decisions offline without starting a server.
- `vexrs doctor`: inspect `protoc`, `buf`, Rust, and Node/pnpm tooling.
- `vexrs new app|service` & `vexrs gen`: scaffold projects/services and compile descriptors or TypeScript bindings.
