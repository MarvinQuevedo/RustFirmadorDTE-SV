use rust_firmador_dte_sv::{
    get_password_valid, parse_xml_from_file, process_and_sign_document,
};
use rsa::{
    pkcs1::EncodeRsaPublicKey,
    pkcs8::EncodePrivateKey,
    RsaPrivateKey,
};
use serde::Serialize;
use sha2::{Digest, Sha512};
use std::io::Write;
use tempfile::NamedTempFile;
use base64::Engine;

#[derive(Serialize)]
struct Dte {
    field1: String,
    field2: i32,
}

#[test]
fn test_full_flow() {
    // 1. Generate RSA Key
    let mut rng = rand::thread_rng();
    let bits = 2048;
    let private_key = RsaPrivateKey::new(&mut rng, bits).expect("failed to generate a key");
    
    // Encode to PKCS8 DER then Base64
    let pkcs8_doc = private_key
        .to_pkcs8_der()
        .expect("failed to encode key");
    let pkcs8_bytes = pkcs8_doc.as_bytes();
    let private_key_base64 = base64::engine::general_purpose::STANDARD.encode(pkcs8_bytes);

    // 2. Prepare Password
    let password = "mysecretpassword";
    let mut hasher = Sha512::new();
    hasher.update(password.as_bytes());
    let password_hash = hex::encode(hasher.finalize());

    // 3. Create XML Content
    // We construct a minimal XML that satisfies the parser
    let xml_content = format!(
        r#"
        <CertificadoMH>
            <_id>123</_id>
            <activo>true</activo>
            <nit>06140101010000</nit>
            <privateKey>
                <encodied>{}</encodied>
                <clave>{}</clave>
                <algorithm>RSA</algorithm>
                <format>PKCS8</format>
                <keyType>Private</keyType>
            </privateKey>
            <publicKey>
                <encodied>dummy_public_key</encodied>
                <clave>dummy</clave>
                <algorithm>RSA</algorithm>
                <format>PKIX</format>
                <keyType>Public</keyType>
            </publicKey>
            <certificado>
                <basicEstructure>
                    <serial>12345</serial>
                    <version>1</version>
                    <signatureAlgorithm>
                        <algorithm>SHA256withRSA</algorithm>
                        <parameters></parameters>
                    </signatureAlgorithm>
                    <issuer>
                        <commonName>Issuer</commonName>
                        <countryName>SV</countryName>
                        <localilyName>SS</localilyName>
                        <organizationIdentifier>1</organizationIdentifier>
                        <organizationalName>Org</organizationalName>
                        <organizationalUnit>Unit</organizationalUnit>
                    </issuer>
                    <subject>
                        <commonName>Subject</commonName>
                        <countryName>SV</countryName>
                        <description>Desc</description>
                        <givenName>Given</givenName>
                        <organizationIdentifier>2</organizationIdentifier>
                        <organizationName>OrgName</organizationName>
                        <organizationUnitName>UnitName</organizationUnitName>
                        <surname>Surname</surname>
                    </subject>
                    <subjectPublicKeyInfo>
                        <algorithmIdenitifier>
                            <algorithm>RSA</algorithm>
                            <parameters></parameters>
                        </algorithmIdenitifier>
                        <subjectPublicKey>key</subjectPublicKey>
                    </subjectPublicKeyInfo>
                    <validity>
                        <notAfter>2025-01-01</notAfter>
                        <notBefore>2024-01-01</notBefore>
                    </validity>
                </basicEstructure>
                <extensions>
                    <authorityInfoAccess>
                        <accessDescription>
                            <accessDescription>
                                <accessLocation>
                                    <accessLocation>loc</accessLocation>
                                </accessLocation>
                                <accessMethod></accessMethod>
                            </accessDescription>
                        </accessDescription>
                    </authorityInfoAccess>
                    <authorityKeyIdentifier>
                        <keyIdentifier>id</keyIdentifier>
                    </authorityKeyIdentifier>
                    <basicConstraints>
                        <ca>true</ca>
                    </basicConstraints>
                    <certificatePolicies>
                        <policyInformations></policyInformations>
                    </certificatePolicies>
                    <crlDistributionPoint>
                        <distributionPoint>
                            <distributionPoint>point</distributionPoint>
                        </distributionPoint>
                    </crlDistributionPoint>
                    <extendedKeyUsage>
                        <clientAuth></clientAuth>
                        <emailProtection></emailProtection>
                    </extendedKeyUsage>
                    <keyUsage>
                        <contentCommintment>true</contentCommintment>
                        <crlSignature>true</crlSignature>
                        <dataEncipherment>true</dataEncipherment>
                        <decipherOnly>true</decipherOnly>
                        <digitalSignature>true</digitalSignature>
                        <encipherOnly>true</encipherOnly>
                        <keyAgreement>true</keyAgreement>
                        <keyCertificateSignature>true</keyCertificateSignature>
                    </keyUsage>
                    <qualifiedCertificateStatements>
                        <qcCompliance></qcCompliance>
                        <qcEuRetentionPeriod>10</qcEuRetentionPeriod>
                        <qcPDS>
                            <language>es</language>
                            <pdsLocation></pdsLocation>
                            <url>http://example.com</url>
                        </qcPDS>
                        <qcType>type</qcType>
                    </qualifiedCertificateStatements>
                    <subjectAlternativeNames>
                        <rfc822Name>email@example.com</rfc822Name>
                    </subjectAlternativeNames>
                    <subjectKeyIdentifier>
                        <keyIdentifier>keyid</keyIdentifier>
                    </subjectKeyIdentifier>
                </extensions>
            </certificado>
            <clavePri></clavePri>
            <clavePub></clavePub>
            <fechaDebaja></fechaDebaja>
            <fechaVerificacion></fechaVerificacion>
            <verificado></verificado>
        </CertificadoMH>
        "#,
        private_key_base64, password_hash
    );

    // 4. Write to temp file
    let mut temp_file = NamedTempFile::new().expect("failed to create temp file");
    write!(temp_file, "{}", xml_content).expect("failed to write xml");
    let file_path = temp_file.path();

    // 5. Test parse_xml_from_file
    let cert = parse_xml_from_file(file_path).expect("failed to parse xml");
    assert_eq!(cert.nit, "06140101010000");

    // 6. Test get_password_valid
    let is_valid = get_password_valid(&cert, password).expect("failed to check password");
    assert!(is_valid);

    let is_invalid = get_password_valid(&cert, "wrongpassword").expect("failed to check password");
    assert!(!is_invalid);

    // 7. Test process_and_sign_document
    let dte = Dte {
        field1: "value1".to_string(),
        field2: 123,
    };

    let jws = process_and_sign_document(&cert, &dte).expect("failed to sign");
    println!("JWS: {}", jws);

    // 8. Verify Signature (Basic check that it looks like a JWS)
    let parts: Vec<&str> = jws.split('.').collect();
    assert_eq!(parts.len(), 3);
    
    // We could verify the signature using jsonwebtoken::decode, but we need the public key.
    // Since we generated the key pair, we have it.
    // But process_and_sign_document uses RS512.
    
    use jsonwebtoken::{decode, DecodingKey, Validation};
    
    let public_key = private_key.to_public_key();
    let public_key_der = public_key.to_pkcs1_der().expect("failed to get public key der");
    let decoding_key = DecodingKey::from_rsa_der(public_key_der.as_bytes());
    
    // We need to disable some validations because we didn't set exp/iss etc.
    let mut validation = Validation::new(jsonwebtoken::Algorithm::RS512);
    validation.validate_exp = false;
    validation.required_spec_claims.clear();
    
    #[derive(serde::Deserialize)]
    struct DteClaims {
        field1: String,
        field2: i32,
    }
    
    let token_data = decode::<DteClaims>(&jws, &decoding_key, &validation).expect("failed to verify signature");
    assert_eq!(token_data.claims.field1, "value1");
    assert_eq!(token_data.claims.field2, 123);
}
