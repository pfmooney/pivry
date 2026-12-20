// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Formatting untrusted text for display by terminal clients.

use std::fmt::{self, Write as _};

/// Escapes control characters and bidi formatting controls without
/// allocating an intermediate string.
pub struct TerminalText<'a>(pub &'a str);

/// Lowercase hexadecimal bytes without an intermediate allocation.
pub struct Hex<'a>(pub &'a [u8]);

impl fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// Bytes from an even number of hex digits, in either case.
pub fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

/// Cc controls, plus bidi marks, embeddings, overrides and isolates that
/// could visually reorder or disguise surrounding output.
fn needs_escape(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        )
}

impl fmt::Display for TerminalText<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.0.contains(needs_escape) {
            return f.write_str(self.0);
        }
        for ch in self.0.chars() {
            if needs_escape(ch) {
                write!(f, "{}", ch.escape_unicode())?;
            } else {
                f.write_char(ch)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::TerminalText;

    #[test]
    fn controls_escape_without_altering_plain_text() {
        assert_eq!(TerminalText("CN=ok").to_string(), "CN=ok");
        assert_eq!(
            TerminalText("CN=ok\x1b[31m\u{85}\x7f").to_string(),
            "CN=ok\\u{1b}[31m\\u{85}\\u{7f}"
        );
        assert_eq!(
            TerminalText("a\u{202e}b\u{2066}c\u{2069}\u{200f}\u{61c}é").to_string(),
            "a\\u{202e}b\\u{2066}c\\u{2069}\\u{200f}\\u{61c}é"
        );
    }
}
