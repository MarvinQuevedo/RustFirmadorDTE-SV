pub mod models;

use crate::models::CertificadoMH;
use base64::{engine::general_purpose, Engine as _};
use jsonwebtoken::{EncodingKey, Header};
use rsa::pkcs1::EncodeRsaPrivateKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::RsaPrivateKey;
use serde::Serialize;
use sha2::{Digest, Sha512};
use std::fs;
use std::path::Path;
use thiserror::Error;

/// Errores posibles durante el proceso de firma y validación.
#[derive(Error, Debug)]
pub enum FirmadorError {
    /// No se encontró un certificado activo.
    #[error("No existe certificado activo")]
    CertNotFound,
    /// El certificado o la clave no son válidos.
    #[error("No valido")]
    Invalid,
    /// No se encontró la llave pública para el NIT proporcionado.
    #[error("No existe llave publica para este nit")]
    NoPublicKey,
    /// Error no catalogado.
    #[error("Error no catalogado: {0}")]
    Uncatalogued(String),
    /// Faltan datos requeridos.
    #[error("Son datos requeridos")]
    RequiredData,
    /// Error al convertir JSON a String.
    #[error("Problemas al convertir Json a String")]
    JsonToStringConversion,
    /// Error al convertir String a JSON.
    #[error("Problemas al convertir String a Json")]
    StringToJsonConversion,
    /// No se encontró el archivo especificado.
    #[error("No se encontro el archivo")]
    NoFile,
    /// La contraseña proporcionada no es válida.
    #[error("Password no valido")]
    PasswordInvalido,
    /// Error de entrada/salida.
    #[error("IO Error: {0}")]
    IoError(#[from] std::io::Error),
    /// Error al parsear XML.
    #[error("XML Parse Error: {0}")]
    XmlError(#[from] quick_xml::DeError),
    /// Error al decodificar Base64.
    #[error("Base64 Decode Error: {0}")]
    Base64Error(#[from] base64::DecodeError),
    /// Error relacionado con RSA.
    #[error("RSA Error: {0}")]
    RsaError(#[from] rsa::pkcs8::Error),
    /// Error relacionado con JWT/JWS.
    #[error("JWT Error: {0}")]
    JwtError(#[from] jsonwebtoken::errors::Error),
    /// Error de serialización/deserialización JSON.
    #[error("JSON Error: {0}")]
    JsonError(#[from] serde_json::Error),
}

/// Lee y parsea un archivo XML que contiene el certificado del MH.
///
/// # Argumentos
///
/// * `filename` - Ruta al archivo XML.
///
/// # Retorna
///
/// Retorna una instancia de `CertificadoMH` o un `FirmadorError`.
pub fn parse_xml_from_file<P: AsRef<Path>>(filename: P) -> Result<CertificadoMH, FirmadorError> {
    let content = fs::read_to_string(filename).map_err(|_| FirmadorError::NoFile)?;
    let certificado: CertificadoMH = quick_xml::de::from_str(&content)?;
    Ok(certificado)
}

/// Valida si la contraseña proporcionada coincide con la del certificado.
///
/// # Argumentos
///
/// * `certificado_mh` - Referencia al certificado cargado.
/// * `original_password` - Contraseña en texto plano a validar.
///
/// # Retorna
///
/// `true` si la contraseña es válida, `false` en caso contrario.
pub fn get_password_valid(
    certificado_mh: &CertificadoMH,
    original_password: &str,
) -> Result<bool, FirmadorError> {
    check_password(original_password, &certificado_mh.private_key.clave)
}

fn encrypt_password(password: &str) -> String {
    let mut hasher = Sha512::new();
    hasher.update(password.as_bytes());
    let result = hasher.finalize();
    hex::encode(result)
}

fn check_password(plain_password: &str, hashed_password: &str) -> Result<bool, FirmadorError> {
    let hashed_input = encrypt_password(plain_password);
    Ok(hashed_input == hashed_password)
}

/// Procesa y firma un documento DTE (Documento Tributario Electrónico).
///
/// Esta función toma un certificado y un documento DTE en formato JSON (struct serializable),
/// extrae la llave privada del certificado y genera una firma JWS (JSON Web Signature)
/// utilizando el algoritmo RS512.
///
/// # Argumentos
///
/// * `certificado_mh` - Referencia al certificado que contiene la llave privada.
/// * `dte_json` - El documento DTE a firmar. Debe implementar `Serialize`.
///
/// # Retorna
///
/// Retorna el string JWS firmado o un `FirmadorError`.
pub fn process_and_sign_document<T: Serialize>(
    certificado_mh: &CertificadoMH,
    dte_json: &T,
) -> Result<String, FirmadorError> {
    let valor = &certificado_mh.private_key.encodied;

    if valor.is_empty() {
        return Err(FirmadorError::Invalid);
    }

    let decoded_bytes = general_purpose::STANDARD
        .decode(valor)
        .map_err(|_| FirmadorError::JsonToStringConversion)?; // Mapping to existing error code logic

    let private_key = RsaPrivateKey::from_pkcs8_der(&decoded_bytes).map_err(|_| FirmadorError::NoPublicKey)?;

    // Convert to PKCS1 DER for jsonwebtoken
    let pkcs1_der = private_key.to_pkcs1_der().map_err(|_| FirmadorError::Uncatalogued("Failed to convert to PKCS1".to_string()))?;
    
    // In Go, it signs the JSON string of the DTE.
    // jsonwebtoken takes claims. If we want to sign the DTE as the payload, we can pass it as claims.
    // However, we need to ensure the serialization matches.
    // The Go code does: json.Marshal(dteJson) -> string -> SignWithGoJOSE(string)
    // go-jose creates a JWS with the payload being the bytes of the string.
    // jsonwebtoken creates a JWT. A JWT is a JWS where the payload is a JSON object (Claims).
    // If dte_json is a struct that serializes to a JSON object, then jsonwebtoken will create a valid JWT/JWS.
    // The payload will be the JSON representation of dte_json.
    
    // One difference: go-jose might not enforce that the payload is a JSON object, but here dte_json is likely a JSON object.
    // If dte_json is just a string, jsonwebtoken might fail if it expects a struct/map for claims.
    // But T: Serialize covers it.
    
    let mut header = Header::new(jsonwebtoken::Algorithm::RS512);
    header.typ = None; // go-jose might not set "typ": "JWT" by default. We should check if we need to clear it.
    // go-jose default CompactSerialize doesn't necessarily add "typ":"JWT".
    // Let's try to match go-jose behavior.
    
    let encoding_key = EncodingKey::from_rsa_der(pkcs1_der.as_bytes());
    
    let token = jsonwebtoken::encode(&header, dte_json, &encoding_key)?;
    
    Ok(token)
}

