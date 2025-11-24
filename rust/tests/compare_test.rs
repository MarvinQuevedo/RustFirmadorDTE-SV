use rust_firmador_dte_sv::process_and_sign_document;
use rust_firmador_dte_sv::models::CertificadoMH;
use rsa::{pkcs1::{DecodeRsaPrivateKey, EncodeRsaPublicKey}, RsaPrivateKey};
use rsa::pkcs8::EncodePrivateKey;
use serde::Serialize;
use std::fs;
use jsonwebtoken::{decode, DecodingKey, Validation, Algorithm};
use base64::Engine;

#[derive(Serialize, serde::Deserialize, Debug, PartialEq)]
struct Payload {
    sub: String,
    name: String,
    iat: i64,
}

#[test]
fn test_compare_go_rust() {
    if !std::path::Path::new("private_key.pem").exists() {
        println!("Skipping comparison test: private_key.pem not found. Run `go run cmd/compare/main.go` first.");
        return;
    }

    // 1. Read Private Key
    let key_pem = fs::read_to_string("private_key.pem").expect("failed to read private_key.pem");
    let private_key = RsaPrivateKey::from_pkcs1_pem(&key_pem).expect("failed to parse private key");

    // 2. Read Go JWS
    let go_jws = fs::read_to_string("go.jws").expect("failed to read go.jws");
    let go_jws = go_jws.trim();

    // 3. Verify Go JWS using Rust
    let public_key = private_key.to_public_key();
    let public_key_der = public_key.to_pkcs1_der().expect("failed to get public key der");
    let decoding_key = DecodingKey::from_rsa_der(public_key_der.as_bytes());
    
    let mut validation = Validation::new(Algorithm::RS512);
    validation.validate_exp = false;
    validation.required_spec_claims.clear();

    let token_data = decode::<Payload>(go_jws, &decoding_key, &validation).expect("failed to verify Go JWS with Rust");
    
    println!("Go JWS verified successfully!");
    println!("Claims: {:?}", token_data.claims);

    // 4. Generate Rust JWS
    let pkcs8_doc = private_key.to_pkcs8_der().expect("failed to to_pkcs8_der");
    let pkcs8_base64 = base64::engine::general_purpose::STANDARD.encode(pkcs8_doc.as_bytes());
    
    let mut cert = CertificadoMH::default();
    cert.private_key.encodied = pkcs8_base64;
    
    // Use serde_json::Value to ensure sorted keys, matching Go's map marshaling
    let payload_json = serde_json::json!({
        "sub": "1234567890",
        "name": "John Doe",
        "iat": 1516239022
    });
    
    let rust_jws = process_and_sign_document(&cert, &payload_json).expect("failed to sign with rust");
    
    println!("Rust JWS: {}", rust_jws);
    
    // 5. Compare
    let _rust_token_data = decode::<Payload>(&rust_jws, &decoding_key, &validation).expect("failed to verify Rust JWS");
    
    let go_parts: Vec<&str> = go_jws.split('.').collect();
    let rust_parts: Vec<&str> = rust_jws.split('.').collect();
    
    assert_eq!(go_parts[1], rust_parts[1], "Payloads should match");
    
    if go_parts[0] == rust_parts[0] {
        assert_eq!(go_parts[2], rust_parts[2], "Signatures should match if headers match");
        println!("Perfect match!");
    } else {
        println!("Headers differ: Go={} Rust={}", go_parts[0], rust_parts[0]);
    }
}
