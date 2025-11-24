use rust_firmador_dte_sv::{
    models::CertificadoMH, process_and_sign_document,
};
use rsa::{
    pkcs8::EncodePrivateKey,
    RsaPrivateKey,
};
use serde::Serialize;
use base64::Engine;

#[derive(Serialize)]
struct Dte {
    sub: String,
    name: String,
    iat: i64,
}

fn main() {
    // 1. Generate Key
    let mut rng = rand::thread_rng();
    let bits = 2048;
    let private_key = RsaPrivateKey::new(&mut rng, bits).expect("failed to generate a key");
    
    let pkcs8_doc = private_key.to_pkcs8_der().expect("failed to encode key");
    let pkcs8_base64 = base64::engine::general_purpose::STANDARD.encode(pkcs8_doc.as_bytes());

    // 2. Create Mock Cert
    let mut cert = CertificadoMH::default();
    cert.private_key.encodied = pkcs8_base64;
    cert.nit = "06140101010000".to_string();

    // 3. Payload
    let payload = Dte {
        sub: "1234567890".to_string(),
        name: "John Doe".to_string(),
        iat: 1516239022,
    };

    // 4. Sign
    match process_and_sign_document(&cert, &payload) {
        Ok(jws) => {
            println!("Rust Signed JWS:");
            println!("{}", jws);
        }
        Err(e) => {
            eprintln!("Error signing: {:?}", e);
        }
    }
}
