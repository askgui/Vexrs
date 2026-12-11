//! # vexrs-errors
//!
//! gRPC status codes, `#[derive(VexrsError)]`, and non-leaking public error messages.
//!
//! Regras:
//! - O texto de `Display` (thiserror) é só para **log**; nunca vai ao cliente.
//! - A única mensagem enviada ao cliente é [`VexrsError::public_message`].
//! - `#[code(Internal)]` sempre usa a mensagem genérica [`INTERNAL_PUBLIC_MESSAGE`].
//! - Os detalhes internos (erro e cadeia `source()`) viajam em `x-vexrs-source-details-bin`
//!   até a camada de resposta do servidor, que registra e **remove** esse metadata.
//!
//! ## Falhas de compilação garantidas pelo derive
//!
//! Variante sem `#[code(...)]` não compila:
//! ```compile_fail
//! use vexrs_errors::VexrsError;
//! #[derive(Debug, VexrsError)]
//! enum Bad {
//!     #[public("falha")]
//!     MissingCode,
//! }
//! impl std::fmt::Display for Bad {
//!     fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { Ok(()) }
//! }
//! impl std::error::Error for Bad {}
//! ```
//!
//! Variante não-`Internal` sem `#[public("...")]` não compila:
//! ```compile_fail
//! use vexrs_errors::VexrsError;
//! #[derive(Debug, VexrsError)]
//! enum Bad {
//!     #[code(NotFound)]
//!     MissingPublic,
//! }
//! impl std::fmt::Display for Bad {
//!     fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { Ok(()) }
//! }
//! impl std::error::Error for Bad {}
//! ```
//!
//! `#[public(...)]` com expressão não literal não compila:
//! ```compile_fail
//! use vexrs_errors::VexrsError;
//! #[derive(Debug, VexrsError)]
//! enum Bad {
//!     #[code(InvalidArgument)]
//!     #[public(123)]
//!     NonLiteral,
//! }
//! impl std::fmt::Display for Bad {
//!     fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { Ok(()) }
//! }
//! impl std::error::Error for Bad {}
//! ```
//!
//! `#[code(Internal)]` com `#[public("...")]` não compila:
//! ```compile_fail
//! use vexrs_errors::VexrsError;
//! #[derive(Debug, VexrsError)]
//! enum Bad {
//!     #[code(Internal)]
//!     #[public("vaza algo")]
//!     InternalWithPublic,
//! }
//! impl std::fmt::Display for Bad {
//!     fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { Ok(()) }
//! }
//! impl std::error::Error for Bad {}
//! ```

extern crate self as vexrs_errors;

use std::fmt::Write as _;

use tonic::metadata::{Binary, MetadataKey, MetadataValue};
use vexrs_core::headers::SOURCE_DETAILS_BIN;

pub use tonic;
pub use vexrs_errors_derive::VexrsError;

/// Códigos gRPC do Vexrs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Code {
    Ok = 0,
    Cancelled = 1,
    Unknown = 2,
    InvalidArgument = 3,
    DeadlineExceeded = 4,
    NotFound = 5,
    AlreadyExists = 6,
    PermissionDenied = 7,
    ResourceExhausted = 8,
    FailedPrecondition = 9,
    Aborted = 10,
    OutOfRange = 11,
    Unimplemented = 12,
    Internal = 13,
    Unavailable = 14,
    DataLoss = 15,
    Unauthenticated = 16,
}

impl Code {
    pub fn as_i32(self) -> i32 {
        self as i32
    }
}

impl From<Code> for tonic::Code {
    fn from(code: Code) -> Self {
        match code {
            Code::Ok => tonic::Code::Ok,
            Code::Cancelled => tonic::Code::Cancelled,
            Code::Unknown => tonic::Code::Unknown,
            Code::InvalidArgument => tonic::Code::InvalidArgument,
            Code::DeadlineExceeded => tonic::Code::DeadlineExceeded,
            Code::NotFound => tonic::Code::NotFound,
            Code::AlreadyExists => tonic::Code::AlreadyExists,
            Code::PermissionDenied => tonic::Code::PermissionDenied,
            Code::ResourceExhausted => tonic::Code::ResourceExhausted,
            Code::FailedPrecondition => tonic::Code::FailedPrecondition,
            Code::Aborted => tonic::Code::Aborted,
            Code::OutOfRange => tonic::Code::OutOfRange,
            Code::Unimplemented => tonic::Code::Unimplemented,
            Code::Internal => tonic::Code::Internal,
            Code::Unavailable => tonic::Code::Unavailable,
            Code::DataLoss => tonic::Code::DataLoss,
            Code::Unauthenticated => tonic::Code::Unauthenticated,
        }
    }
}

/// Mensagem pública de `Internal`: genérica e fixa, sem detalhe.
pub const INTERNAL_PUBLIC_MESSAGE: &str = "internal error";
/// Mensagem usada quando uma variante não declara texto público.
pub const DEFAULT_PUBLIC_MESSAGE: &str = "request failed";

/// Origem tipada de um erro de domínio (`#[origin("dominio.regra")]`),
/// reexportada de [`vexrs_core::DomainOrigin`].
///
/// ```compile_fail
/// use vexrs_errors::VexrsError;
/// #[derive(Debug, thiserror::Error, VexrsError)]
/// enum BadOriginEmpty {
///     #[error("bad")]
///     #[code(PermissionDenied)]
///     #[public("negado")]
///     #[origin("")]
///     Denied,
/// }
/// ```
///
/// ```compile_fail
/// use vexrs_errors::VexrsError;
/// #[derive(Debug, thiserror::Error, VexrsError)]
/// enum BadOriginChars {
///     #[error("bad")]
///     #[code(PermissionDenied)]
///     #[public("negado")]
///     #[origin("Widget.Bad-Rule")]
///     Denied,
/// }
/// ```
pub use vexrs_core::DomainOrigin;

pub trait VexrsError: std::error::Error {
    fn code(&self) -> Code;

    /// Texto literal enviado ao cliente. `None` = usar a mensagem padrão.
    fn public_message(&self) -> Option<&'static str>;

    /// Identificador interno da regra de negócio (`#[origin("dominio.regra")]`).
    /// Nunca é enviado ao cliente em `grpc-message` nem em `x-vexrs-source-details-bin`.
    fn internal_origin(&self) -> Option<&'static str> {
        None
    }
}

/// O que o cliente recebe. Nunca contém o `Display` do erro.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicStatus {
    pub code: Code,
    pub message: String,
}

pub fn to_public_status<E: VexrsError + ?Sized>(error: &E) -> PublicStatus {
    let code = error.code();
    let message = if code == Code::Internal {
        INTERNAL_PUBLIC_MESSAGE
    } else {
        error.public_message().unwrap_or(DEFAULT_PUBLIC_MESSAGE)
    };
    PublicStatus {
        code,
        message: message.to_string(),
    }
}

/// Formata o detalhe interno (`Display` + cadeia de `source()`) para log no portão.
pub fn format_internal_details(error: &(dyn std::error::Error + 'static)) -> String {
    let mut out = error.to_string();
    let mut current = error.source();
    while let Some(cause) = current {
        let _ = write!(out, " | caused by: {}", cause);
        current = cause.source();
    }
    out
}

/// Converte um [`VexrsError`] em `tonic::Status` contendo apenas a mensagem pública
/// e anexando os detalhes internos em `x-vexrs-source-details-bin` para a camada de log.
pub fn to_tonic_status<E: VexrsError + 'static>(error: &E) -> tonic::Status {
    let public = to_public_status(error);
    let mut status = tonic::Status::new(tonic::Code::from(public.code), public.message);
    let details = format_internal_details(error);
    let key = MetadataKey::<Binary>::from_static(SOURCE_DETAILS_BIN);
    status
        .metadata_mut()
        .insert_bin(key, MetadataValue::from_bytes(details.as_bytes()));
    if let Some(origin) = error.internal_origin() {
        status.set_source(std::sync::Arc::new(DomainOrigin(origin)));
    }
    status
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    #[derive(Debug, thiserror::Error, VexrsError)]
    enum WidgetError {
        #[error("missing argument: {0}")]
        #[code(InvalidArgument)]
        #[public("argumento obrigatório ausente")]
        MissingArgument(String),

        #[error("widget {widget_id} not found for tenant {tenant}")]
        #[code(NotFound)]
        #[public("item não encontrado")]
        NotFound { widget_id: String, tenant: String },

        #[error("storage error")]
        #[code(Internal)]
        Storage(#[source] io::Error),

        #[error("unexpected empty")]
        #[code(FailedPrecondition)]
        #[public("estado inválido")]
        EmptyState,

        #[error("actor cannot delete this widget")]
        #[code(PermissionDenied)]
        #[public("operação não permitida")]
        #[origin("widget.only_owner_can_delete")]
        NotOwner,
    }

    #[test]
    fn public_message_replaces_display() {
        let err = WidgetError::MissingArgument("data".into());
        let status = to_public_status(&err);
        assert_eq!(status.code, Code::InvalidArgument);
        assert_eq!(status.message, "argumento obrigatório ausente");
        assert!(!status.message.contains("data"));

        let empty = WidgetError::EmptyState;
        assert_eq!(to_public_status(&empty).code, Code::FailedPrecondition);

        let nf = WidgetError::NotFound {
            widget_id: "w_1".into(),
            tenant: "t_1".into(),
        };
        let nf_status = to_public_status(&nf);
        assert_eq!(nf_status.code, Code::NotFound);
        assert_eq!(nf_status.message, "item não encontrado");
    }

    #[test]
    fn internal_never_leaks_detail() {
        let err = WidgetError::Storage(io::Error::other("SELECT * FROM widgets WHERE secret=1"));
        let status = to_public_status(&err);
        assert_eq!(status.code, Code::Internal);
        assert_eq!(status.message, INTERNAL_PUBLIC_MESSAGE);
        assert!(!status.message.contains("SELECT"));
    }

    #[test]
    fn tonic_status_keeps_public_message_and_attaches_internal_metadata() {
        let err = WidgetError::Storage(io::Error::other("SELECT * FROM widgets WHERE secret=1"));
        let status: tonic::Status = err.into();
        assert_eq!(status.code(), tonic::Code::Internal);
        assert_eq!(status.message(), INTERNAL_PUBLIC_MESSAGE);

        let key = MetadataKey::<Binary>::from_static(SOURCE_DETAILS_BIN);
        let raw = status
            .metadata()
            .get_bin(key)
            .expect("source details bin must be attached for log layer");
        let text = String::from_utf8(raw.to_bytes().unwrap().to_vec()).unwrap();
        assert!(text.contains("storage error"));
        assert!(text.contains("SELECT * FROM widgets"));
    }

    #[test]
    fn grpc_code_numbers_match_the_spec() {
        assert_eq!(Code::NotFound.as_i32(), 5);
        assert_eq!(Code::PermissionDenied.as_i32(), 7);
        assert_eq!(Code::Unauthenticated.as_i32(), 16);
    }

    #[test]
    fn origin_is_internal_and_never_in_public_message_or_source_details_bin() {
        let err = WidgetError::NotOwner;
        assert_eq!(err.internal_origin(), Some("widget.only_owner_can_delete"));
        assert_eq!(WidgetError::EmptyState.internal_origin(), None);

        let status: tonic::Status = err.into();
        assert_eq!(status.code(), tonic::Code::PermissionDenied);
        assert_eq!(status.message(), "operação não permitida");
        assert!(!status.message().contains("widget.only_owner_can_delete"));

        let key = MetadataKey::<Binary>::from_static(SOURCE_DETAILS_BIN);
        let raw = status.metadata().get_bin(key).expect("source details bin");
        let text = String::from_utf8(raw.to_bytes().unwrap().to_vec()).unwrap();
        assert!(!text.contains("widget.only_owner_can_delete"));

        let source_origin = std::error::Error::source(&status)
            .and_then(|s| s.downcast_ref::<DomainOrigin>())
            .map(|o| o.0);
        assert_eq!(source_origin, Some("widget.only_owner_can_delete"));
    }
}
