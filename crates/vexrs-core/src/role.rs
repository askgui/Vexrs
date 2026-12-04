//! Papéis (spec §6.2.1, regra 4).
//!
//! Papéis de organização têm ordem: `Member < Admin`.
//! `PlatformAdmin` é um eixo separado, válido só na superfície ADMIN (invariante I11):
//! não satisfaz papéis de organização e vice-versa.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    Member,
    /// `ADMIN_ROLE` no `.proto`.
    Admin,
    PlatformAdmin,
}

impl Role {
    fn rank(self) -> u8 {
        match self {
            Role::Member => 1,
            Role::Admin => 2,
            Role::PlatformAdmin => 3,
        }
    }

    /// Papel imediatamente abaixo, quando existe. Usado pelo teste de varredura (§13.1).
    /// `Member` e `PlatformAdmin` não têm papel abaixo.
    pub fn below(self) -> Option<Role> {
        match self {
            Role::Member => None,
            Role::Admin => Some(Role::Member),
            Role::PlatformAdmin => None,
        }
    }

    /// `self` (papel que o principal tem) satisfaz `required` (papel mínimo do método)?
    pub fn satisfies(self, required: Role) -> bool {
        match (self, required) {
            (Role::PlatformAdmin, Role::PlatformAdmin) => true,
            (Role::PlatformAdmin, _) | (_, Role::PlatformAdmin) => false,
            (have, need) => have.rank() >= need.rank(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn org_roles_are_ordered() {
        assert!(Role::Admin.satisfies(Role::Member));
        assert!(Role::Member.satisfies(Role::Member));
        assert!(!Role::Member.satisfies(Role::Admin));
    }

    #[test]
    fn platform_admin_is_a_separate_axis() {
        assert!(Role::PlatformAdmin.satisfies(Role::PlatformAdmin));
        assert!(!Role::PlatformAdmin.satisfies(Role::Member));
        assert!(!Role::Admin.satisfies(Role::PlatformAdmin));
    }

    #[test]
    fn below_is_none_for_lowest_roles() {
        assert_eq!(Role::Admin.below(), Some(Role::Member));
        assert_eq!(Role::Member.below(), None);
        assert_eq!(Role::PlatformAdmin.below(), None);
    }
}
