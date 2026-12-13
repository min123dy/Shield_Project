//! Offline password generation. No history, clipboard or automatic persistence.
use crate::harden::{SecretBuf, SECRET_CAP};
use crate::i18n::t;
use crate::progress::R;
use zeroize::Zeroizing;

#[derive(Clone, Copy)]
pub struct Options {
    pub length: usize,
    pub upper: bool,
    pub lower: bool,
    pub digits: bool,
    pub symbols: bool,
    pub distinct: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self { length: 24, upper: true, lower: true, digits: true, symbols: true, distinct: true }
    }
}

impl Options {
    pub fn generate(&self) -> R<SecretBuf> {
        self.sample(crate::entropy::fill_random)
    }

    fn sample(&self, mut fill: impl FnMut(&mut [u8]) -> R<()>) -> R<SecretBuf> {
        let mut alphabet = Vec::new();
        let mut mask = 0u8;
        for (enabled, bit, chars) in [
            (self.upper, 1, "ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
            (self.lower, 2, "abcdefghijklmnopqrstuvwxyz"),
            (self.digits, 4, "0123456789"),
            (self.symbols, 8, "!#$%&()*+,-./:;<=>?@[]^_{|}~"),
        ] {
            if enabled {
                mask |= bit;
                alphabet.extend(chars.bytes().filter(|b| !self.distinct || !b"0O1Il|".contains(b)).map(|b| (b, bit)));
            }
        }
        if alphabet.is_empty() || !(8..=SECRET_CAP).contains(&self.length) {
            return Err(t("gen.invalid").into());
        }
        // Discard the incomplete range of the final bucket. Reject entire
        // strings missing a class so every accepted string has the same odds.
        let limit = 256 - 256 % alphabet.len();
        let mut pool = Zeroizing::new([0u8; 512]);
        let mut pos = pool.len();
        let mut result = SecretBuf::new();
        for _ in 0..256 {
            let mut seen = 0u8;
            result.clear();
            for _ in 0..self.length {
                let mut accepted = false;
                for _ in 0..128 {
                    if pos == pool.len() {
                        fill(&mut pool[..])?;
                        pos = 0;
                    }
                    let n = pool[pos] as usize;
                    pos += 1;
                    if n < limit {
                        let (b, bit) = alphabet[n % alphabet.len()];
                        result.push_str(std::str::from_utf8(&[b]).map_err(|_| t("gen.invalid"))?);
                        seen |= bit;
                        accepted = true;
                        break;
                    }
                }
                if !accepted {
                    return Err(t("err.rng").into());
                }
            }
            if mask == seen {
                return Ok(result);
            }
        }
        Err(t("err.rng").into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requested_classes_and_length_are_exact() {
        for mask in 1..16 {
            for length in [8, 24, SECRET_CAP] {
                let o = Options { length, upper: mask & 1 != 0, lower: mask & 2 != 0, digits: mask & 4 != 0, symbols: mask & 8 != 0, distinct: true };
                let s = o.generate().unwrap();
                let p = s.as_str();
                assert_eq!(p.len(), length);
                assert_eq!(p.bytes().any(|b| b.is_ascii_uppercase()), o.upper);
                assert_eq!(p.bytes().any(|b| b.is_ascii_lowercase()), o.lower);
                assert_eq!(p.bytes().any(|b| b.is_ascii_digit()), o.digits);
                assert_eq!(p.bytes().any(|b| b.is_ascii_punctuation()), o.symbols);
                assert!(!p.bytes().any(|b| b"0O1Il|".contains(&b)));
            }
        }
    }

    #[test]
    fn invalid_options_and_failed_randomness_stop() {
        let mut o = Options::default();
        assert!(o.sample(|_| Err("rng".into())).is_err());
        assert!(o.sample(|b| { b.fill(255); Ok(()) }).is_err());
        for length in [0, 7, SECRET_CAP + 1] {
            o.length = length;
            assert!(o.generate().is_err());
        }
        assert!(Options { length: 24, upper: false, lower: false, digits: false, symbols: false, distinct: true }.generate().is_err());
    }
}
