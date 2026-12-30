use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

pub struct ControllerClient {
    socket_path: String,
}

fn encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn find_separator(buf: &[u8]) -> Option<(usize, usize)> {
    if let Some(idx) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some((idx, idx + 4));
    }
    buf.windows(2)
        .position(|w| w == b"\n\n")
        .map(|idx| (idx, idx + 2))
}

fn decode_chunked(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(rel) = body[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let line = String::from_utf8_lossy(&body[pos..pos + rel]);
        let size_text = line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_text, 16) else {
            break;
        };
        pos += rel + 2;
        if size == 0 {
            break;
        }
        if pos + size > body.len() {
            out.extend_from_slice(&body[pos..]);
            break;
        }
        out.extend_from_slice(&body[pos..pos + size]);
        pos += size;
        if body.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        }
    }
    out
}

fn parse_response(buf: &[u8]) -> (u16, String) {
    let Some((head_end, body_start)) = find_separator(buf) else {
        return (0, String::new());
    };
    let head = String::from_utf8_lossy(&buf[..head_end]);
    let mut lines = head.lines();
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            } else if key == "content-length" {
                content_length = val.parse::<usize>().ok();
            }
        }
    }
    let body_bytes = &buf[body_start..];
    let decoded = if chunked {
        decode_chunked(body_bytes)
    } else if let Some(len) = content_length {
        if len <= body_bytes.len() {
            body_bytes[..len].to_vec()
        } else {
            body_bytes.to_vec()
        }
    } else {
        body_bytes.to_vec()
    };
    (status, String::from_utf8_lossy(&decoded).to_string())
}

impl ControllerClient {
    pub fn new(socket_path: impl Into<String>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
    }

    pub fn socket_path(&self) -> &str {
        &self.socket_path
    }

    /// Send an HTTP request over the private Unix socket.
    pub fn request(&self, method: &str, path: &str) -> std::io::Result<(u16, String)> {
        self.request_body(method, path, None)
    }

    pub fn request_body(
        &self,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> std::io::Result<(u16, String)> {
        let mut stream = UnixStream::connect(&self.socket_path)?;
        let timeout = if path.contains("/delay") { 20 } else { 10 };
        stream.set_read_timeout(Some(Duration::from_secs(timeout)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        let mut req = format!(
            "{} {} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAccept: application/json\r\n",
            method, path
        );
        if let Some(b) = body {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
        req.push_str("\r\n");
        if let Some(b) = body {
            req.push_str(b);
        }
        stream.write_all(req.as_bytes())?;
        stream.flush()?;
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf)?;
        Ok(parse_response(&buf))
    }

    pub fn get_version(&self) -> std::io::Result<(u16, String)> {
        self.request("GET", "/version")
    }

    pub fn get_configs(&self) -> std::io::Result<(u16, String)> {
        self.request("GET", "/configs")
    }

    pub fn patch_configs(&self, body: &str) -> std::io::Result<(u16, String)> {
        self.request_body("PATCH", "/configs", Some(body))
    }

    pub fn get_proxies(&self) -> std::io::Result<(u16, String)> {
        self.request("GET", "/proxies")
    }

    pub fn get_proxy(&self, name: &str) -> std::io::Result<(u16, String)> {
        self.request("GET", &format!("/proxies/{}", encode_component(name)))
    }

    pub fn select_proxy(&self, group: &str, proxy: &str) -> std::io::Result<(u16, String)> {
        let body = serde_json::json!({ "name": proxy }).to_string();
        self.request_body(
            "PUT",
            &format!("/proxies/{}", encode_component(group)),
            Some(&body),
        )
    }

    pub fn proxy_delay(
        &self,
        proxy: &str,
        url: &str,
        timeout_ms: u64,
    ) -> std::io::Result<(u16, String)> {
        self.request(
            "GET",
            &format!(
                "/proxies/{}/delay?timeout={}&url={}",
                encode_component(proxy),
                timeout_ms,
                encode_component(url)
            ),
        )
    }

    pub fn get_groups(&self) -> std::io::Result<(u16, String)> {
        self.request("GET", "/group")
    }

    pub fn get_group(&self, group: &str) -> std::io::Result<(u16, String)> {
        self.request("GET", &format!("/group/{}", encode_component(group)))
    }

    pub fn group_delay(
        &self,
        group: &str,
        url: &str,
        timeout_ms: u64,
    ) -> std::io::Result<(u16, String)> {
        self.request(
            "GET",
            &format!(
                "/group/{}/delay?timeout={}&url={}",
                encode_component(group),
                timeout_ms,
                encode_component(url)
            ),
        )
    }

    pub fn get_rules(&self) -> std::io::Result<(u16, String)> {
        self.request("GET", "/rules")
    }

    pub fn get_providers(&self) -> std::io::Result<(u16, String)> {
        self.request("GET", "/providers/proxies")
    }

    pub fn update_provider(&self, name: &str) -> std::io::Result<(u16, String)> {
        self.request(
            "PUT",
            &format!("/providers/proxies/{}", encode_component(name)),
        )
    }

    pub fn get_connections(&self) -> std::io::Result<(u16, String)> {
        self.request("GET", "/connections")
    }

    pub fn dns_query(&self, name: &str, qtype: &str) -> std::io::Result<(u16, String)> {
        self.request(
            "GET",
            &format!(
                "/dns/query?name={}&type={}",
                encode_component(name),
                encode_component(qtype)
            ),
        )
    }

    pub fn flush_dns(&self) -> std::io::Result<(u16, String)> {
        self.request("POST", "/cache/dns/flush")
    }

    pub fn available(&self) -> bool {
        self.get_version().map(|(s, _)| s == 200).unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::decode_chunked;

    #[test]
    fn chunked_body_decodes() {
        let body = b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(body), b"Wikipedia");
    }
}
