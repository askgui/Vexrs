//! # vexrs-loadtest
//!
//! Teste de carga orientado à **política** do Vexrs.
//!
//! Diferente de um gerador de requisições genérico, aqui cada usuário virtual é uma *persona*
//! (credencial + contexto) que percorre jornadas declaradas sobre o contrato `.proto`, e cada
//! resposta é comparada com a **expectativa do gate**:
//!
//! - `ResourceExhausted` inesperado é *shed* (o rate limit agiu), não falta de capacidade;
//! - uma negação esperada (outro tenant, papel insuficiente) que **volta com sucesso** é uma
//!   *violação de segurança* sob concorrência, com tolerância zero;
//! - recurso de outro tenant respondendo `PermissionDenied` em vez de `NotFound` é vazamento de
//!   existência;
//! - repetição com a mesma `idempotency-key` precisa vir do cache de idempotência;
//! - se o próprio gerador atrasar, o nível é marcado **inválido** em vez de culpar o servidor.
//!
//! Antes de gerar carga, [`plan::analyze`] cruza a configuração com o [`vexrs_policy::PolicyModel`]
//! e prevê quando o rate limit declarado vai mascarar a medição.

pub mod cli;
pub mod code;
pub mod config;
pub mod conn;
pub mod cred;
pub mod engine;
pub mod init;
pub mod plan;
pub mod prepare;
pub mod report;
pub mod safety;
pub mod stats;
pub mod template;
pub mod wire;

/// Erros são mensagens para o operador (a CLI as imprime como estão).
pub type Result<T> = std::result::Result<T, String>;
