//! Códigos de status gRPC e a classificação de resultados do teste de carga.

use serde::Deserialize;

/// Código de status gRPC. Também é o vocabulário de `expect` nos passos da jornada.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
pub enum Code {
    Ok,
    Cancelled,
    Unknown,
    InvalidArgument,
    DeadlineExceeded,
    NotFound,
    AlreadyExists,
    PermissionDenied,
    ResourceExhausted,
    FailedPrecondition,
    Aborted,
    OutOfRange,
    Unimplemented,
    Internal,
    Unavailable,
    DataLoss,
    Unauthenticated,
}

impl Code {
    pub fn from_i32(code: i32) -> Code {
        match code {
            0 => Code::Ok,
            1 => Code::Cancelled,
            3 => Code::InvalidArgument,
            4 => Code::DeadlineExceeded,
            5 => Code::NotFound,
            6 => Code::AlreadyExists,
            7 => Code::PermissionDenied,
            8 => Code::ResourceExhausted,
            9 => Code::FailedPrecondition,
            10 => Code::Aborted,
            11 => Code::OutOfRange,
            12 => Code::Unimplemented,
            13 => Code::Internal,
            14 => Code::Unavailable,
            15 => Code::DataLoss,
            16 => Code::Unauthenticated,
            _ => Code::Unknown,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Code::Ok => "Ok",
            Code::Cancelled => "Cancelled",
            Code::Unknown => "Unknown",
            Code::InvalidArgument => "InvalidArgument",
            Code::DeadlineExceeded => "DeadlineExceeded",
            Code::NotFound => "NotFound",
            Code::AlreadyExists => "AlreadyExists",
            Code::PermissionDenied => "PermissionDenied",
            Code::ResourceExhausted => "ResourceExhausted",
            Code::FailedPrecondition => "FailedPrecondition",
            Code::Aborted => "Aborted",
            Code::OutOfRange => "OutOfRange",
            Code::Unimplemented => "Unimplemented",
            Code::Internal => "Internal",
            Code::Unavailable => "Unavailable",
            Code::DataLoss => "DataLoss",
            Code::Unauthenticated => "Unauthenticated",
        }
    }

    /// Códigos que um passo pode declarar como resultado esperado de uma **negação**.
    pub fn is_denial(self) -> bool {
        matches!(
            self,
            Code::NotFound
                | Code::PermissionDenied
                | Code::Unauthenticated
                | Code::InvalidArgument
                | Code::FailedPrecondition
        )
    }

    /// Mapeamento HTTP → gRPC usado só quando a resposta não traz `grpc-status`
    /// (por exemplo, um proxy na frente do serviço).
    pub fn from_http(status: u16) -> Code {
        match status {
            200 => Code::Unknown,
            400 => Code::InvalidArgument,
            401 => Code::Unauthenticated,
            403 => Code::PermissionDenied,
            404 => Code::NotFound,
            409 => Code::Aborted,
            412 => Code::FailedPrecondition,
            429 => Code::ResourceExhausted,
            503 => Code::Unavailable,
            504 => Code::DeadlineExceeded,
            s if s >= 500 => Code::Internal,
            _ => Code::Unknown,
        }
    }
}

/// Violação de uma invariante de segurança observada **sob carga**.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ViolationKind {
    /// Uma negação esperada (outro tenant, papel insuficiente...) devolveu `Ok`.
    DeniedAccessSucceeded,
    /// Recurso de outro tenant devolveu `PermissionDenied` em vez de `NotFound`
    /// (revela a existência do recurso).
    ExistenceLeak,
    /// Repetição com a mesma `idempotency-key` não veio do cache de idempotência.
    ReplayMiss,
}

impl ViolationKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ViolationKind::DeniedAccessSucceeded => "acesso_negado_foi_concedido",
            ViolationKind::ExistenceLeak => "vazamento_de_existencia",
            ViolationKind::ReplayMiss => "replay_de_idempotencia_ausente",
        }
    }

    pub fn describe(self) -> &'static str {
        match self {
            ViolationKind::DeniedAccessSucceeded => {
                "uma chamada que deveria ser negada foi atendida com sucesso"
            }
            ViolationKind::ExistenceLeak => {
                "recurso de outro tenant respondeu PermissionDenied em vez de NotFound"
            }
            ViolationKind::ReplayMiss => {
                "a repetição com a mesma idempotency-key não veio do cache de idempotência"
            }
        }
    }
}

/// Resultado classificado de uma chamada.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Sucesso esperado.
    Ok,
    /// Negação que o passo declarou esperar (`expect`).
    ExpectedDenial,
    /// `ResourceExhausted` inesperado: o gate de taxa agiu. Não mede capacidade.
    Shed,
    /// `Aborted` inesperado (duplicata de idempotência em andamento).
    Contention,
    /// Qualquer outro status diferente do esperado.
    Unexpected(String),
    /// Falha de conexão ou de protocolo.
    Transport,
    /// Estourou `request_timeout_ms`.
    Timeout,
    /// Invariante de segurança quebrada.
    Violation(ViolationKind),
}

impl Outcome {
    /// Conta para a taxa de erro (violações são contadas à parte).
    pub fn is_error(&self) -> bool {
        matches!(
            self,
            Outcome::Shed
                | Outcome::Contention
                | Outcome::Unexpected(_)
                | Outcome::Transport
                | Outcome::Timeout
        )
    }
}

/// Classifica o status recebido contra a expectativa declarada no passo.
///
/// Regras:
/// - esperado `Ok`: `Ok` é sucesso; `ResourceExhausted` é `Shed`; `Aborted` é `Contention`.
/// - esperada uma negação: o mesmo código é `ExpectedDenial`; `Ok` é **violação**;
///   `NotFound` esperado e `PermissionDenied` recebido é **vazamento de existência**.
pub fn classify(expect: Code, got: Code) -> Outcome {
    if got == expect {
        return if expect == Code::Ok {
            Outcome::Ok
        } else {
            Outcome::ExpectedDenial
        };
    }
    if expect.is_denial() && got == Code::Ok {
        return Outcome::Violation(ViolationKind::DeniedAccessSucceeded);
    }
    if expect == Code::NotFound && got == Code::PermissionDenied {
        return Outcome::Violation(ViolationKind::ExistenceLeak);
    }
    match got {
        Code::ResourceExhausted => Outcome::Shed,
        Code::Aborted => Outcome::Contention,
        other => Outcome::Unexpected(other.as_str().to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expected_ok_and_denials() {
        assert_eq!(classify(Code::Ok, Code::Ok), Outcome::Ok);
        assert_eq!(
            classify(Code::NotFound, Code::NotFound),
            Outcome::ExpectedDenial
        );
    }

    #[test]
    fn granted_access_on_expected_denial_is_a_violation() {
        for denial in [
            Code::NotFound,
            Code::PermissionDenied,
            Code::Unauthenticated,
        ] {
            assert_eq!(
                classify(denial, Code::Ok),
                Outcome::Violation(ViolationKind::DeniedAccessSucceeded)
            );
        }
    }

    #[test]
    fn cross_tenant_permission_denied_is_an_existence_leak() {
        assert_eq!(
            classify(Code::NotFound, Code::PermissionDenied),
            Outcome::Violation(ViolationKind::ExistenceLeak)
        );
        // O inverso não é vazamento: apenas um status inesperado.
        assert_eq!(
            classify(Code::PermissionDenied, Code::NotFound),
            Outcome::Unexpected("NotFound".into())
        );
    }

    #[test]
    fn rate_limit_and_contention_are_not_confused_with_failures_of_capacity() {
        assert_eq!(classify(Code::Ok, Code::ResourceExhausted), Outcome::Shed);
        assert_eq!(classify(Code::Ok, Code::Aborted), Outcome::Contention);
        assert_eq!(
            classify(Code::NotFound, Code::ResourceExhausted),
            Outcome::Shed
        );
        assert_eq!(
            classify(Code::Ok, Code::Internal),
            Outcome::Unexpected("Internal".into())
        );
    }

    #[test]
    fn violations_do_not_count_as_plain_errors() {
        assert!(!Outcome::Violation(ViolationKind::ReplayMiss).is_error());
        assert!(Outcome::Shed.is_error());
        assert!(!Outcome::ExpectedDenial.is_error());
    }

    #[test]
    fn http_fallback_mapping() {
        assert_eq!(Code::from_http(429), Code::ResourceExhausted);
        assert_eq!(Code::from_http(404), Code::NotFound);
        assert_eq!(Code::from_http(502), Code::Internal);
    }
}
