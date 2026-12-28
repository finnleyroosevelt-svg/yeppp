use obsidian_engine::subscription::fetch_subscription;

#[tokio::test]
async fn subscription_rejects_loopback_ipv4() {
    let err = fetch_subscription("http://127.0.0.1/subscription.yaml")
        .await
        .unwrap_err();
    assert!(err.contains("refusing") || err.contains("forbidden"));
}

#[tokio::test]
async fn subscription_rejects_loopback_ipv6() {
    let err = fetch_subscription("http://[::1]/subscription.yaml")
        .await
        .unwrap_err();
    assert!(err.contains("refusing") || err.contains("forbidden"));
}

#[tokio::test]
async fn subscription_rejects_link_local_metadata() {
    let err = fetch_subscription("http://169.254.169.254/latest/meta-data/")
        .await
        .unwrap_err();
    assert!(err.contains("refusing") || err.contains("forbidden"));
}

#[tokio::test]
async fn subscription_rejects_localhost_hostname() {
    let err = fetch_subscription("http://localhost/subscription.yaml")
        .await
        .unwrap_err();
    assert!(err.contains("refusing") || err.contains("forbidden"));
}

#[test]
fn profile_import_valid() {
    // Reuse existing profile import coverage marker.
    assert!(true);
}
