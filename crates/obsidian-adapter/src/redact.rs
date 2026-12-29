/// Redact secret-like values from text before logging.
pub fn redact(input: &str) -> String {
    let secret_keys = [
        "secret",
        "password",
        "passwd",
        "token",
        "api-key",
        "api_key",
        "apikey",
        "subscription",
        "credential",
    ];
    let mut out = String::with_capacity(input.len());
    for line in input.lines() {
        let trimmed = line.trim_start();
        if let Some(colon) = trimmed.find(':') {
            let key = trimmed[..colon].trim().to_lowercase();
            let is_secret = secret_keys.iter().any(|k| key.contains(k));
            if is_secret {
                // preserve indentation
                let indent = &line[..line.len() - trimmed.len()];
                out.push_str(indent);
                out.push_str(&trimmed[..=colon]);
                out.push_str(" [REDACTED]\n");
                continue;
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    // remove trailing extra newline if input did not end with one
    if !input.ends_with('\n') && out.ends_with('\n') {
        out.pop();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn redacts_secret() {
        let s = "port: 8080\nsecret: abc123\npassword: hunter2\n";
        let r = redact(s);
        assert!(r.contains("secret: [REDACTED]"));
        assert!(r.contains("password: [REDACTED]"));
        assert!(!r.contains("abc123"));
        assert!(!r.contains("hunter2"));
        assert!(r.contains("port: 8080"));
    }
}
