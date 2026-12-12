//! Enquadramento gRPC / gRPC-Web e leitura de status das respostas.

use bytes::{BufMut, Bytes, BytesMut};
use http::HeaderMap;

use crate::code::Code;

/// Cabeçalhos do protocolo de fio do Vexrs (ver `docs/spec/wire-protocol.md`).
pub const H_CONTEXT: &str = "x-vexrs-context";
pub const H_API_KEY: &str = "x-api-key";
pub const H_TOKEN: &str = "x-vexrs-token";
pub const H_VERSION: &str = "x-vexrs-version";
pub const H_IDEMPOTENCY: &str = "idempotency-key";
pub const H_REPLAY: &str = "x-vexrs-idempotent-replay";

/// Quadro gRPC: 1 byte de flags (0) + 4 bytes de tamanho + mensagem.
pub fn frame(message: &[u8]) -> Bytes {
    let mut buf = BytesMut::with_capacity(5 + message.len());
    buf.put_u8(0);
    buf.put_u32(message.len() as u32);
    buf.extend_from_slice(message);
    buf.freeze()
}

/// Resposta já interpretada.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed {
    pub http_status: u16,
    pub code: Code,
    /// A resposta trouxe `grpc-status` (ou foi mapeada do HTTP).
    pub has_grpc_status: bool,
    /// `x-vexrs-idempotent-replay: true`.
    pub replay: bool,
}

fn header_str<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

/// Lê `grpc-status` nos cabeçalhos, nos trailers HTTP/2 ou no quadro de trailers do gRPC-Web.
pub fn parse_response(
    grpc_web: bool,
    http_status: u16,
    headers: &HeaderMap,
    trailers: Option<&HeaderMap>,
    body: &[u8],
) -> Parsed {
    let mut status: Option<i32> =
        header_str(headers, "grpc-status").and_then(|s| s.trim().parse().ok());
    if status.is_none() {
        status = trailers
            .and_then(|t| header_str(t, "grpc-status"))
            .and_then(|s| s.trim().parse().ok());
    }
    let mut replay = header_str(headers, H_REPLAY).is_some_and(|v| v.eq_ignore_ascii_case("true"));
    if status.is_none() && grpc_web {
        let (s, r) = scan_web_trailers(body);
        status = s;
        replay = replay || r;
    }
    if let Some(t) = trailers {
        replay = replay || header_str(t, H_REPLAY).is_some_and(|v| v.eq_ignore_ascii_case("true"));
    }
    match status {
        Some(code) => Parsed {
            http_status,
            code: Code::from_i32(code),
            has_grpc_status: true,
            replay,
        },
        None => Parsed {
            http_status,
            code: Code::from_http(http_status),
            has_grpc_status: http_status != 200,
            replay,
        },
    }
}

/// Percorre os quadros do corpo gRPC-Web procurando o quadro de trailers (bit 0x80).
fn scan_web_trailers(bytes: &[u8]) -> (Option<i32>, bool) {
    let mut status = None;
    let mut replay = false;
    let mut off = 0usize;
    while off + 5 <= bytes.len() {
        let flags = bytes[off];
        let len = u32::from_be_bytes([
            bytes[off + 1],
            bytes[off + 2],
            bytes[off + 3],
            bytes[off + 4],
        ]) as usize;
        let end = off + 5 + len;
        if end > bytes.len() {
            break;
        }
        if flags & 0x80 != 0 {
            if let Ok(text) = std::str::from_utf8(&bytes[off + 5..end]) {
                for line in text.lines() {
                    if let Some((k, v)) = line.split_once(':') {
                        let k = k.trim().to_ascii_lowercase();
                        let v = v.trim();
                        if k == "grpc-status" {
                            status = v.parse().ok();
                        } else if k == H_REPLAY && v.eq_ignore_ascii_case("true") {
                            replay = true;
                        }
                    }
                }
            }
        }
        off = end;
    }
    (status, replay)
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn frame_has_five_byte_prefix() {
        let f = frame(&[1, 2, 3]);
        assert_eq!(&f[..], &[0, 0, 0, 0, 3, 1, 2, 3]);
        assert_eq!(&frame(&[])[..], &[0, 0, 0, 0, 0]);
    }

    #[test]
    fn status_from_headers_trailers_only_response() {
        let mut h = HeaderMap::new();
        h.insert("grpc-status", HeaderValue::from_static("5"));
        let p = parse_response(false, 200, &h, None, &[]);
        assert_eq!(p.code, Code::NotFound);
        assert!(p.has_grpc_status);
    }

    #[test]
    fn status_from_h2_trailers_and_replay_header() {
        let mut h = HeaderMap::new();
        h.insert(H_REPLAY, HeaderValue::from_static("true"));
        let mut t = HeaderMap::new();
        t.insert("grpc-status", HeaderValue::from_static("0"));
        let p = parse_response(false, 200, &h, Some(&t), &[]);
        assert_eq!(p.code, Code::Ok);
        assert!(p.replay);
    }

    #[test]
    fn status_from_grpc_web_trailer_frame() {
        let payload = b"grpc-status: 8\r\ngrpc-message: slow%20down\r\n";
        let mut body = Vec::new();
        body.extend_from_slice(&[0, 0, 0, 0, 2, 9, 9]); // quadro de dados
        body.push(0x80);
        body.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        body.extend_from_slice(payload);
        let p = parse_response(true, 200, &HeaderMap::new(), None, &body);
        assert_eq!(p.code, Code::ResourceExhausted);
        assert!(p.has_grpc_status);
    }

    #[test]
    fn missing_grpc_status_on_http_200_is_unknown_and_flagged() {
        let p = parse_response(false, 200, &HeaderMap::new(), None, &[]);
        assert_eq!(p.code, Code::Unknown);
        assert!(!p.has_grpc_status);
    }

    #[test]
    fn proxy_http_error_without_grpc_status_is_mapped() {
        let p = parse_response(false, 429, &HeaderMap::new(), None, &[]);
        assert_eq!(p.code, Code::ResourceExhausted);
    }

    #[test]
    fn truncated_web_frames_do_not_panic() {
        let body = [0x80, 0, 0, 0, 200, 1, 2];
        let p = parse_response(true, 200, &HeaderMap::new(), None, &body);
        assert_eq!(p.code, Code::Unknown);
    }
}
