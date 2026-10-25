//! Shared HTTP test plumbing; scripts are copied so callers can build bodies dynamically.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use url::Url;

use crate::config::Config;

pub fn test_config(base: &Url) -> Config {
    Config::from_map(&std::collections::HashMap::from([
        ("DEFENDER_TENANT_ID".into(), "t".into()),
        ("DEFENDER_CLIENT_ID".into(), "c".into()),
        ("DEFENDER_CLIENT_SECRET".into(), "s".into()),
        ("DD_API_TOKEN".into(), "token".into()),
        ("HTTP_MAX_ATTEMPTS".into(), "1".into()),
        ("DD_URL".into(), base.as_str().into()),
    ]))
    .unwrap()
}

pub fn vulnerability(value: serde_json::Value) -> crate::domain::Vulnerability {
    serde_json::from_value::<crate::defender::VulnRow>(value)
        .unwrap()
        .into()
}

pub fn test_http() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap()
}

/// Explicit status + JSON body per request. Logs request lines and bodies, not headers.
/// `http://mock` in response bodies is replaced with this server's origin.
pub fn spawn_scripted_dojo(script: Vec<(u16, &str)>) -> (Url, Arc<Mutex<Vec<String>>>) {
    let script: Vec<_> = script
        .into_iter()
        .map(|(status, body)| (status, body.to_owned()))
        .collect();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let log = Arc::new(Mutex::new(Vec::new()));
    let requests = log.clone();
    std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        for (status, body) in script {
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "mock request deadline exceeded");
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(e) => panic!("mock accept failed: {e}"),
                }
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let mut length = 0;
            loop {
                let mut header = String::new();
                assert_ne!(reader.read_line(&mut header).unwrap(), 0);
                if header == "\r\n" {
                    break;
                }
                if let Some((key, value)) = header.split_once(':') {
                    if key.eq_ignore_ascii_case("content-length") {
                        length = value.trim().parse::<usize>().unwrap();
                    }
                }
            }
            let mut request_body = vec![0; length];
            reader.read_exact(&mut request_body).unwrap();
            drop(reader);
            requests.lock().unwrap().push(format!(
                "{}\n{}",
                line.trim_end(),
                String::from_utf8(request_body).unwrap()
            ));
            let payload = body.replace("http://mock", &format!("http://{addr}"));
            let reason = reqwest::StatusCode::from_u16(status)
                .unwrap()
                .canonical_reason()
                .unwrap_or("Test");
            let location = if status == 302 {
                format!("Location: {payload}\r\n")
            } else {
                String::new()
            };
            write!(stream, "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\n{location}Content-Length: {}\r\nConnection: close\r\n\r\n{payload}", payload.len()).unwrap();
        }
    });
    (Url::parse(&format!("http://{addr}")).unwrap(), log)
}
