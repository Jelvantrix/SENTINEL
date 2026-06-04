use sentinel_evidence::vault::compute_sha256;

#[tauri::command]
pub fn compute_evidence_hash(data: String) -> Result<String, String> {
    Ok(compute_sha256(data.as_bytes()))
}

#[tauri::command]
pub fn verify_evidence_integrity(data: String, expected_hash: String) -> Result<bool, String> {
    let actual = compute_sha256(data.as_bytes());
    Ok(actual == expected_hash)
}
