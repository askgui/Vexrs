//! # vexrs-testing (esqueleto)
//!
//! Harness de testes de segurança (spec §13). Planejado para a v0.3:
//!
//! - `TestApp::start(build_server)`: sobe o servidor com o pipeline real.
//! - Identidades: `tenant("acme").user(Role::Member)`, `api_key()`, tokens de portal.
//! - Asserções: `assert_code`, `assert_denied`, `assert_replayed`, `assert_rate_limited`.
//! - Inspeção de eventos de segurança (§7.12).
//! - Teste de varredura (§13.1) e isolamento entre tenants (§13.2).
//!
//! Por enquanto só existe a matriz de papéis usada pela varredura.

use vexrs_core::Role;

/// Papéis de organização, do menor ao maior. Base do caso "papel insuficiente" (§13.1).
pub fn org_roles() -> [Role; 2] {
    [Role::Member, Role::Admin]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn org_roles_are_ascending() {
        let [low, high] = org_roles();
        assert!(high.satisfies(low));
        assert!(!low.satisfies(high));
        assert_eq!(high.below(), Some(low));
    }
}
