use obsidian_common::{decode_frame, encode_frame, read_frame, write_frame, MAX_FRAME_SIZE};

#[test]
fn ipc_rejects_oversized_declared_length() {
    let mut buf = vec![0u8; 8];
    let oversized = (MAX_FRAME_SIZE as u32) + 1;
    buf[..4].copy_from_slice(&oversized.to_be_bytes());
    assert!(decode_frame::<serde_json::Value>(&buf).is_err());
}

#[test]
fn ipc_rejects_short_frame() {
    assert!(decode_frame::<serde_json::Value>(&[1, 2, 3]).is_err());
}

#[test]
fn ipc_rejects_malformed_json() {
    let payload = b"{not json";
    let mut framed = (payload.len() as u32).to_be_bytes().to_vec();
    framed.extend_from_slice(payload);
    assert!(decode_frame::<serde_json::Value>(&framed).is_err());
}

#[test]
fn ipc_roundtrip_small_frame() {
    let v = serde_json::json!({"hello": "world"});
    let framed = encode_frame(&v).unwrap();
    let dec: serde_json::Value = decode_frame(&framed).unwrap();
    assert_eq!(dec, v);
}

#[test]
fn ipc_write_frame_rejects_oversized_payload() {
    let payload = vec![0u8; MAX_FRAME_SIZE + 1];
    let mut out = Vec::new();
    assert!(write_frame(&mut out, &payload).is_err());
}

#[test]
fn ipc_read_frame_rejects_oversized_length() {
    use std::io::Cursor;
    let oversized = (MAX_FRAME_SIZE as u32) + 1;
    let mut input = oversized.to_be_bytes().to_vec();
    let mut cursor = Cursor::new(input);
    assert!(read_frame(&mut cursor).is_err());
}
