// SPDX-License-Identifier: GPL-2.0-or-later
//! Fetching a file over HTTP(S) (`CHTTPDownloadThread`): redirects followed,
//! at most [`MAX_DOWNLOAD`], within [`TIMEOUT`], and only if newer than the
//! copy already there when asked to (`checkDownloadNewer`).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// `/eMule/NetworkInterface`: HTTP goes out through it too (set once at
/// start, as aMule's HTTP session takes it at construction).
static INTERFACE: std::sync::RwLock<Option<String>> = std::sync::RwLock::new(None);

/// The interface HTTP requests are bound to from now on.
pub fn set_interface(name: Option<String>) {
    *INTERFACE.write().unwrap_or_else(|e| e.into_inner()) = name;
}

/// The proxy HTTP goes through (`ApplyProxyToSession`): an HTTP one only;
/// with SOCKS, HTTP is made direct, as aMule's web session takes HTTP
/// proxies alone.
static PROXY: std::sync::RwLock<Option<remule_net::proxy::Proxy>> = std::sync::RwLock::new(None);

/// The proxy from now on.
pub fn set_proxy(proxy: Option<remule_net::proxy::Proxy>) {
    if let Some(p) = &proxy {
        if p.kind != remule_net::proxy::ProxyKind::Http {
            tracing::debug!("SOCKS proxies are not supported for HTTP; HTTP will be made direct");
        }
    }
    *PROXY.write().unwrap_or_else(|e| e.into_inner()) = proxy;
}

/// The proxy URL reqwest takes for an HTTP proxy, its user and password
/// sent as Basic authentication.
fn http_proxy() -> Option<reqwest::Proxy> {
    #[cfg(test)]
    let test = TEST_PROXY.with(|t| t.borrow().clone());
    #[cfg(not(test))]
    let test: Option<remule_net::proxy::Proxy> = None;
    let p = match test {
        Some(p) => p,
        None => PROXY.read().unwrap_or_else(|e| e.into_inner()).clone()?,
    };
    if p.kind != remule_net::proxy::ProxyKind::Http {
        return None;
    }
    let proxy = reqwest::Proxy::all(format!("http://{}:{}", p.host, p.port)).ok()?;
    Some(match &p.auth {
        Some((user, pass)) if !user.is_empty() => proxy.basic_auth(user, pass),
        _ => proxy,
    })
}

#[cfg(test)]
thread_local! {
    /// This thread's proxy, in place of the daemon's (tests run side by side).
    pub static TEST_PROXY: std::cell::RefCell<Option<remule_net::proxy::Proxy>> =
        const { std::cell::RefCell::new(None) };
}

/// `MAX_HTTP_DOWNLOAD_SIZE`.
pub const MAX_DOWNLOAD: u64 = 256 * 1024 * 1024;
/// The whole request, connect to last byte.
pub const TIMEOUT: Duration = Duration::from_secs(120);

/// The body of `url`, if the server answers 200 with no more than
/// [`MAX_DOWNLOAD`] bytes.
pub async fn fetch(url: &str) -> Result<Vec<u8>, String> {
    fetch_if_newer(url, None)
        .await?
        .ok_or_else(|| format!("HTTP {}", reqwest::StatusCode::NOT_MODIFIED))
}

/// [`fetch`], sending `If-Modified-Since: since` when there is a date
/// (`CHTTPDownloadThread::CHTTPDownloadThread`, `OnStateEvent`): `None`
/// when the server answers 304, the file not being newer (`HTTP_Skipped`).
pub async fn fetch_if_newer(
    url: &str,
    since: Option<SystemTime>,
) -> Result<Option<Vec<u8>>, String> {
    #[allow(unused_mut)]
    let mut builder = reqwest::Client::builder()
        .user_agent("aMule")
        .connect_timeout(Duration::from_secs(30))
        .timeout(TIMEOUT);
    let interface = INTERFACE.read().unwrap_or_else(|e| e.into_inner()).clone();
    if let Some(name) = interface {
        // Where it can be bound; elsewhere, as where aMule cannot bind its
        // HTTP, it follows the default route.
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            builder = builder.interface(&name);
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let _ = name;
    }
    if let Some(p) = http_proxy() {
        builder = builder.proxy(p);
    }
    let client = builder.build().map_err(|e| e.to_string())?;
    let mut req = client.get(url);
    if let Some(t) = since {
        let date = http_date(t);
        tracing::debug!("If-Modified-Since: {date}");
        req = req.header(reqwest::header::IF_MODIFIED_SINCE, date);
    }
    let mut resp = req.send().await.map_err(|e| e.to_string())?;
    if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
        tracing::debug!("Skipped download because requested file is not newer.");
        return Ok(None);
    }
    if resp.status() != reqwest::StatusCode::OK {
        return Err(format!("HTTP {}", resp.status()));
    }
    if resp.content_length().is_some_and(|n| n > MAX_DOWNLOAD) {
        return Err(format!("larger than {} MiB", MAX_DOWNLOAD >> 20));
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        if body.len() as u64 + chunk.len() as u64 > MAX_DOWNLOAD {
            return Err(format!("larger than {} MiB", MAX_DOWNLOAD >> 20));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Some(body))
}

/// `CHTTPDownloadThread::FormatDateHTTP`: an RFC 2616 date in GMT, such as
/// `Thu, 14 Jan 2010 15:40:23 GMT` (a time before 1970 as 1970).
pub fn http_date(t: SystemTime) -> String {
    // 1970-01-01 was a Thursday.
    const DOW: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let secs = t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Howard Hinnant's civil_from_days, for days since 1970-01-01.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "{}, {day:02} {} {year} {:02}:{:02}:{:02} GMT",
        DOW[(days % 7) as usize],
        MONTHS[(month - 1) as usize],
        rem / 3600,
        rem / 60 % 60,
        rem % 60
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn dates_are_formatted_as_format_date_http_does() {
        let at = |s| UNIX_EPOCH + Duration::from_secs(s);
        assert_eq!(http_date(at(0)), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(
            http_date(at(1_263_483_623)),
            "Thu, 14 Jan 2010 15:40:23 GMT"
        );
        assert_eq!(http_date(at(951_782_400)), "Tue, 29 Feb 2000 00:00:00 GMT");
        assert_eq!(
            http_date(at(1_798_761_599)),
            "Thu, 31 Dec 2026 23:59:59 GMT"
        );
        assert_eq!(
            http_date(UNIX_EPOCH - Duration::from_secs(5)),
            "Thu, 01 Jan 1970 00:00:00 GMT"
        );
    }

    /// A web server answering 304 to a request with `If-Modified-Since`,
    /// else 200 with `body`; each request's head, lower-cased, is passed on.
    pub(crate) async fn conditional_web(
        body: &'static [u8],
    ) -> (String, tokio::sync::mpsc::UnboundedReceiver<String>) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/ipfilter.dat", l.local_addr().unwrap());
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                let reply = if head.contains("\r\nif-modified-since:") {
                    b"HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n".to_vec()
                } else {
                    let mut r = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .into_bytes();
                    r.extend_from_slice(body);
                    r
                };
                let _ = tx.send(head);
                let _ = s.write_all(&reply).await;
            }
        });
        (url, rx)
    }

    #[tokio::test]
    async fn if_modified_since_is_sent_only_with_a_date() {
        let (url, mut seen) = conditional_web(b"list").await;
        let got = fetch_if_newer(&url, None).await.unwrap();
        assert_eq!(got.as_deref(), Some(&b"list"[..]));
        assert!(!seen.recv().await.unwrap().contains("if-modified-since"));
        assert_eq!(fetch(&url).await.unwrap(), b"list");
        assert!(!seen.recv().await.unwrap().contains("if-modified-since"));
        let since = UNIX_EPOCH + Duration::from_secs(1_263_483_623);
        assert_eq!(fetch_if_newer(&url, Some(since)).await.unwrap(), None);
        assert!(seen
            .recv()
            .await
            .unwrap()
            .contains("\r\nif-modified-since: thu, 14 jan 2010 15:40:23 gmt\r\n"));
    }
}
