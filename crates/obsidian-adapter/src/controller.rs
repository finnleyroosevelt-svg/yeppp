use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

pub struct ControllerClient {
    socket_path: String,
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

    /// Send a raw HTTP request over the Unix socket and return (status_code, body).
    pub fn request(&self, method: &str, path: &str) -> std::io::Result<(u16, String)> {
        let mut stream = UnixStream::connect(&self.socket_path)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        let req = format!(
            "{} {} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAccept: application/json\r\n\r\n",
            method, path
        );
        stream.write_all(req.as_bytes())?;
        stream.flush()?;
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf)?;
        let text = String::from_utf8_lossy(&buf).to_string();
        // parse status
        let status = text
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        // body after blank line
        let body = if let Some(idx) = text.find("\r\n\r\n") {
            text[idx + 4..].to_string()
        } else if let Some(idx) = text.find("\n\n") {
            text[idx + 2..].to_string()
        } else {
            String::new()
        };
        Ok((status, body))
    }

    pub fn get_version(&self) -> std::io::Result<(u16, String)> {
        self.request("GET", "/version")
    }

    pub fn get_configs(&self) -> std::io::Result<(u16, String)> {
        self.request("GET", "/configs")
    }

    pub fn patch_configs(&self, body: &str) -> std::io::Result<(u16, String)> {
        let mut stream = UnixStream::connect(&self.socket_path)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        let req = format!(
            "PATCH /configs HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\nAccept: application/json\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(req.as_bytes())?;
        stream.flush()?;
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf)?;
        let text = String::from_utf8_lossy(&buf).to_string();
        let status = text
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let body = if let Some(idx) = text.find("\r\n\r\n") {
            text[idx + 4..].to_string()
        } else if let Some(idx) = text.find("\n\n") {
            text[idx + 2..].to_string()
        } else {
            String::new()
        };
        Ok((status, body))
    }

    pub fn get_proxies(&self) -> std::io::Result<(u16, String)> {
        self.request("GET", "/proxies")
    }

    pub fn available(&self) -> bool {
        self.get_version().map(|(s, _)| s == 200).unwrap_or(false)
    }
}
