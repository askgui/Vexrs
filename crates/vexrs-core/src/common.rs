//! Tipos comuns equivalentes a `proto/vexrs/common/v1/common.proto` (spec §10.2).
//!
//! Decimais e dinheiro são representados como texto validado (`DecimalText`),
//! evitando imprecisão de ponto flutuante (`f64`/`double`).

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommonTypeError {
    InvalidDecimal(String),
    InvalidDate { year: i32, month: i32, day: i32 },
}

impl fmt::Display for CommonTypeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CommonTypeError::InvalidDecimal(raw) => {
                write!(
                    f,
                    "decimal inválido `{}` (esperado número decimal textual)",
                    raw
                )
            }
            CommonTypeError::InvalidDate { year, month, day } => {
                write!(
                    f,
                    "data civil inválida: {:04}-{:02}-{:02}",
                    year, month, day
                )
            }
        }
    }
}

impl std::error::Error for CommonTypeError {}

/// Representação textual validada correspondente a `vexrs.common.v1.Decimal`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DecimalText(String);

impl DecimalText {
    pub fn parse(raw: &str) -> Result<Self, CommonTypeError> {
        let trimmed = raw.trim();
        let unsigned = trimmed
            .strip_prefix('-')
            .or_else(|| trimmed.strip_prefix('+'))
            .unwrap_or(trimmed);

        if unsigned.is_empty() {
            return Err(CommonTypeError::InvalidDecimal(raw.to_string()));
        }

        let mut parts = unsigned.split('.');
        let int_part = parts.next().unwrap_or("");
        let frac_part = parts.next();
        if parts.next().is_some() {
            return Err(CommonTypeError::InvalidDecimal(raw.to_string()));
        }
        if int_part.is_empty() || !int_part.chars().all(|c| c.is_ascii_digit()) {
            return Err(CommonTypeError::InvalidDecimal(raw.to_string()));
        }
        if let Some(frac) = frac_part {
            if frac.is_empty() || !frac.chars().all(|c| c.is_ascii_digit()) {
                return Err(CommonTypeError::InvalidDecimal(raw.to_string()));
            }
        }

        Ok(Self(trimmed.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DecimalText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Data civil sem fuso horário, equivalente a `vexrs.common.v1.Date`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CivilDate {
    year: i32,
    month: u8,
    day: u8,
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i32, month: i32) -> Option<u8> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if is_leap_year(year) { 29 } else { 28 }),
        _ => None,
    }
}

impl CivilDate {
    pub fn new(year: i32, month: i32, day: i32) -> Result<Self, CommonTypeError> {
        let Some(max_day) = days_in_month(year, month) else {
            return Err(CommonTypeError::InvalidDate { year, month, day });
        };
        if !(1..=9999).contains(&year) || day < 1 || day > i32::from(max_day) {
            return Err(CommonTypeError::InvalidDate { year, month, day });
        }
        Ok(Self {
            year,
            month: month as u8,
            day: day as u8,
        })
    }

    pub fn year(self) -> i32 {
        self.year
    }

    pub fn month(self) -> u8 {
        self.month
    }

    pub fn day(self) -> u8 {
        self.day
    }
}

impl fmt::Display for CivilDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

/// Parâmetros normalizados equivalentes a `vexrs.common.v1.Pagination`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pagination {
    pub page_size: u32,
    pub page_token: Option<String>,
}

impl Pagination {
    pub const DEFAULT_PAGE_SIZE: u32 = 50;
    pub const MAX_PAGE_SIZE: u32 = 200;

    pub fn clamped(page_size: u32, page_token: impl Into<String>) -> Self {
        let token = page_token.into();
        let trimmed = token.trim().to_string();
        let normalized_size = if page_size == 0 {
            Self::DEFAULT_PAGE_SIZE
        } else {
            page_size.min(Self::MAX_PAGE_SIZE)
        };
        Self {
            page_size: normalized_size,
            page_token: if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PageInfo {
    pub next_page_token: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimal_text_accepts_signed_numbers_and_rejects_junk() {
        assert_eq!(DecimalText::parse(" 12.34 ").unwrap().as_str(), "12.34");
        assert_eq!(DecimalText::parse("-0.50").unwrap().as_str(), "-0.50");
        assert_eq!(DecimalText::parse("100").unwrap().as_str(), "100");
        assert!(DecimalText::parse("").is_err());
        assert!(DecimalText::parse("12.3.4").is_err());
        assert!(DecimalText::parse("12.").is_err());
        assert!(DecimalText::parse("NaN").is_err());
    }

    #[test]
    fn civil_date_validates_calendar_and_leap_years() {
        assert_eq!(
            CivilDate::new(2024, 2, 29).unwrap().to_string(),
            "2024-02-29"
        );
        assert!(CivilDate::new(2025, 2, 29).is_err());
        assert!(CivilDate::new(2026, 4, 31).is_err());
        assert!(CivilDate::new(2026, 13, 1).is_err());
    }

    #[test]
    fn pagination_clamps_limits_and_normalizes_empty_token() {
        let p0 = Pagination::clamped(0, "   ");
        assert_eq!(p0.page_size, Pagination::DEFAULT_PAGE_SIZE);
        assert_eq!(p0.page_token, None);

        let p_big = Pagination::clamped(5000, "cur_2");
        assert_eq!(p_big.page_size, Pagination::MAX_PAGE_SIZE);
        assert_eq!(p_big.page_token.as_deref(), Some("cur_2"));
    }
}
