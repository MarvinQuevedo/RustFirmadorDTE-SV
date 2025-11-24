//! Servidor API REST para el firmador de documentos electrónicos (DTE).
//!
//! Este binario levanta un servidor HTTP utilizando Axum que expone endpoints
//! para firmar documentos JSON utilizando certificados del MH.

use axum::{
    extract::Json,
    http::StatusCode,
    response::IntoResponse,
    routing::post,
    Router,
};
use rust_firmador_dte_sv::{
    get_password_valid, models::FirmarDocumentoFilter, parse_xml_from_file, process_and_sign_document
};
use serde::Serialize;
use std::net::SocketAddr;
use std::env;
use dotenv::dotenv;

#[derive(Serialize)]
struct ResponseBody<T> {
    status: String,
    body: T,
}

#[derive(Serialize)]
struct ErrorBody {
    codigo: String,
    mensaje: String,
}

impl<T> ResponseBody<T> {
    fn ok(body: T) -> Self {
        Self {
            status: "OK".to_string(),
            body,
        }
    }
}

impl ResponseBody<ErrorBody> {
    fn error(codigo: String, mensaje: String) -> ResponseBody<ErrorBody> {
        ResponseBody {
            status: "error".to_string(),
            body: ErrorBody { codigo, mensaje },
        }
    }
}

async fn handle_document_signing(
    Json(filter): Json<FirmarDocumentoFilter>,
) -> impl IntoResponse {
    let certificado_firmador_dir = env::var("CertificadoFirmador").unwrap_or_else(|_| "./".to_string());
    let cert_path = format!("{}{}.crt", certificado_firmador_dir, filter.nit);

    let certificado_mh = match parse_xml_from_file(&cert_path) {
        Ok(cert) => cert,
        Err(e) => {
            let err_body = ResponseBody::error("801".to_string(), format!("Error reading certificate: {}", e));
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(err_body)).into_response();
        }
    };

    match get_password_valid(&certificado_mh, &filter.password_pri) {
        Ok(valid) => {
            if !valid {
                let err_body = ResponseBody::error("PasswordInvalido".to_string(), format!("Password no valido: {}", certificado_mh.nit));
                return (StatusCode::INTERNAL_SERVER_ERROR, Json(err_body)).into_response();
            }
        }
        Err(e) => {
            let err_body = ResponseBody::error("804".to_string(), format!("Error validating password: {}", e));
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(err_body)).into_response();
        }
    }

    match process_and_sign_document(&certificado_mh, &filter.dte_json) {
        Ok(jws) => {
            let response = ResponseBody::ok(jws);
            (StatusCode::OK, Json(response)).into_response()
        }
        Err(e) => {
            let err_body = ResponseBody::error("804".to_string(), format!("Error signing document: {}", e));
            (StatusCode::INTERNAL_SERVER_ERROR, Json(err_body)).into_response()
        }
    }
}

#[tokio::main]
async fn main() {
    dotenv().ok();
    tracing_subscriber::fmt::init();

    let app = Router::new()
        .route("/firmardocumento/", post(handle_document_signing));

    let addr = SocketAddr::from(([0, 0, 0, 0], 8113));
    println!("listening on {}", addr);
    
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}
