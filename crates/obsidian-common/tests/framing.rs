use obsidian_common::{decode_frame, encode_frame};

#[test]
fn frame_roundtrip() {
    let v = serde_json::json!({"a": 1});
    let buf = encode_frame(&v).unwrap();
    let dec: serde_json::Value = decode_frame(&buf).unwrap();
    assert_eq!(dec, v);
}
