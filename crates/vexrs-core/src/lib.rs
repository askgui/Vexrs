//! # vexrs-core
//!
//! Tipos centrais do Vexrs (spec §2, §7.3, §7.6):
//!
//! - [`Role`]: papéis ordenados.
//! - [`Actor`] e [`AuthorizedState`]: o único lugar de onde o handler obtém escopo e ator.
//! - [`typed_id!`]: IDs nominais no lugar de `String` crua.
//! - [`SecretString`]: segredo que nunca aparece em log.
//! - [`headers`]: nomes dos headers do protocolo de fio (spec §11).

pub mod common;
pub mod headers;
pub mod ids;
pub mod role;
pub mod secret;
pub mod state;

pub use common::{CivilDate, CommonTypeError, DecimalText, PageInfo, Pagination};
pub use ids::{IdError, OrganizationId, TenantId, UserId};
pub use role::Role;
pub use secret::SecretString;
pub use state::{Actor, AuthorizedState, ScopeError, TenantScope};
