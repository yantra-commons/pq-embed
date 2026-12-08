//! Kconfig-style configuration parsing (sdkconfig, .config, prj.conf, wolfBoot .config).
//!
//! Tolerates CRLF, `KEY="value"`, `KEY=value`, `# KEY is not set`, and wolfBoot's
//! `KEY?=value` / `KEY := value` forms.

/// One setting with its 1-based line number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    pub key: String,
    /// None for `# KEY is not set`.
    pub value: Option<String>,
    pub line: usize,
    pub raw: String,
}

/// Parsed configuration file.
#[derive(Debug, Clone, Default)]
pub struct Config {
    pub settings: Vec<Setting>,
}

impl Config {
    /// Parses text. Never fails; unrecognised lines are ignored.
    pub fn parse(text: &str) -> Self {
        let mut settings = Vec::new();
        for (i, raw_line) in text.split('\n').enumerate() {
            let line = raw_line.trim_end_matches('\r');
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("# ") {
                if let Some(key) = rest.strip_suffix(" is not set") {
                    if is_key(key) {
                        settings.push(Setting {
                            key: key.to_string(),
                            value: None,
                            line: i + 1,
                            raw: line.to_string(),
                        });
                    }
                }
                continue;
            }
            if t.starts_with('#') || t.is_empty() {
                continue;
            }
            let Some(eq) = t.find('=') else { continue };
            let (k, v) = t.split_at(eq);
            let key = k.trim().trim_end_matches(['?', ':', '+']).trim();
            if !is_key(key) {
                continue;
            }
            let v = v.get(1..).unwrap_or("").trim();
            let v = v
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(v);
            settings.push(Setting {
                key: key.to_string(),
                value: Some(v.to_string()),
                line: i + 1,
                raw: line.to_string(),
            });
        }
        Config { settings }
    }

    /// Last setting for `key` (later lines win, as in Kconfig and make).
    pub fn get(&self, key: &str) -> Option<&Setting> {
        self.settings.iter().rev().find(|s| s.key == key)
    }

    /// True if `key` is set to `y`.
    pub fn is_y(&self, key: &str) -> bool {
        self.get(key).and_then(|s| s.value.as_deref()) == Some("y")
    }

    /// Value of `key` if set.
    pub fn value(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(|s| s.value.as_deref())
    }
}

fn is_key(k: &str) -> bool {
    !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_crlf_quotes_and_not_set() {
        let c = Config::parse("A=\"x y\"\r\n# B is not set\r\nC=y\r\nSIGN?=ML_DSA\nD := 4\n");
        assert_eq!(c.value("A"), Some("x y"));
        assert_eq!(c.get("B").map(|s| s.value.clone()), Some(None));
        assert!(c.is_y("C"));
        assert_eq!(c.get("C").map(|s| s.line), Some(3));
        assert_eq!(c.value("SIGN"), Some("ML_DSA"));
        assert_eq!(c.value("D"), Some("4"));
    }

    #[test]
    fn later_lines_win() {
        let c = Config::parse("X=1\nX=2\n");
        assert_eq!(c.value("X"), Some("2"));
    }
}
