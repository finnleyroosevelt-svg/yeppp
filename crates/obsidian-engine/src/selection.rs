use crate::config::ProxyDef;
use crate::proxy::{build_connector, measure_latency};
use std::time::Instant;

/// Measure DIRECT outbound latency to the test URL through the same HTTP(S)
/// probe path used for proxies (no system resolver; uses configured DNS).
pub async fn test_direct_latency(test_url: &str) -> Result<u64, String> {
    let connector = crate::proxy::direct::DirectConnector;
    let start = Instant::now();
    let ms = measure_latency(&connector, test_url).await?;
    Ok(ms.max(start.elapsed().as_millis() as u64))
}

/// Measure latency through the actual proxy tunnel to the test URL.
pub async fn test_proxy_latency(def: &ProxyDef, test_url: &str) -> Result<u64, String> {
    let connector = build_connector(def)?;
    let start = Instant::now();
    let ms = measure_latency(connector.as_ref(), test_url).await?;
    // Preserve monotonic measurement even if the adapter rounds to 0.
    Ok(ms.max(start.elapsed().as_millis() as u64))
}

/// Parallel latency test for a list of proxies.
pub async fn test_all(proxies: &[ProxyDef], test_url: &str) -> Vec<(String, Result<u64, String>)> {
    let mut handles = Vec::new();
    for p in proxies {
        let p = p.clone();
        let url = test_url.to_string();
        handles.push(tokio::spawn(async move {
            let res = test_proxy_latency(&p, &url).await;
            (p.name.clone(), res)
        }));
    }
    let mut out = Vec::new();
    for h in handles {
        if let Ok(r) = h.await {
            out.push(r);
        }
    }
    out
}
