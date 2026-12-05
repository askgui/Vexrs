//! Authorization roles.
//!
//! Organization roles are ordered: `Member < Admin`.
//! `PlatformAdmin` is a separate axis, valid only on the `ADMIN` surface (invariant I11):
//! it does not satisfy organization roles and vice versa.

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

    /// Immediately lower role, when one exists (used by policy sweep tests).
    /// `Member` and `PlatformAdmin` have no lower role.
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
