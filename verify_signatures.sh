#!/bin/bash
set -e

# 1. Generate a shared private key using OpenSSL (or Go)
echo "Generating shared private key..."
openssl genpkey -algorithm RSA -out shared_private_key.pem -pkeyopt rsa_keygen_bits:2048
# Convert to PKCS8 DER and then Base64 for the XML format expected by the app
openssl pkcs8 -topk8 -inform PEM -outform DER -in shared_private_key.pem -out shared_private_key.der -nocrypt
PRIVATE_KEY_BASE64=$(base64 < shared_private_key.der | tr -d '\n')

# Copy keys to subdirectories so they can be found
cp shared_private_key.pem go/
cp shared_private_key.pem rust/

# 2. Create a dummy certificate XML file that both apps can read
NIT="06140101010000"
CERT_FILE="${NIT}.crt"
echo "Creating dummy certificate file: ${CERT_FILE}"
cat <<EOF > "${CERT_FILE}"
<CertificadoMH>
    <_id>123</_id>
    <activo>true</activo>
    <nit>${NIT}</nit>
    <privateKey>
        <encodied>${PRIVATE_KEY_BASE64}</encodied>
        <clave>dummy_password_hash</clave>
        <algorithm>RSA</algorithm>
        <format>PKCS8</format>
        <keyType>Private</keyType>
    </privateKey>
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
EOF

# 3. Define the payload
# Note: We use a JSON string that is already sorted alphabetically to avoid ordering issues between languages
PAYLOAD='{"iat":1516239022,"name":"John Doe","sub":"1234567890"}'

# 4. Run Go implementation (using Docker if needed)
echo "Running Go implementation..."
# We need a small Go script that reads the XML and signs, similar to the main app logic
# Or we can use the existing cmd/compare/main.go but modified to read the key from the XML or PEM
# For simplicity, let's create a temporary Go script that uses the PEM file directly
cat <<EOF > go/cmd/compare/sign_shared.go
package main

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"

	"firmador/factured.com/jwsutils"
)

func main() {
	// Read PEM
	pemData, err := os.ReadFile("shared_private_key.pem")
	if err != nil {
		panic(err)
	}
	block, _ := pem.Decode(pemData)
	// Try PKCS1 first, then PKCS8
	privateKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		// Try PKCS8
		pk8, err2 := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err2 != nil {
			panic(fmt.Sprintf("Failed to parse private key: %v, %v", err, err2))
		}
		var ok bool
		privateKey, ok = pk8.(*rsa.PrivateKey)
		if !ok {
			panic("Not an RSA private key")
		}
	}

	// Payload
	payloadMap := map[string]interface{}{
		"sub":  "1234567890",
		"name": "John Doe",
		"iat":  1516239022,
	}
	payloadBytes, err := json.Marshal(payloadMap)
	if err != nil {
		panic(err)
	}
	payload := string(payloadBytes)

	// Sign
	jws, err := jwsutils.SignWithGoJOSE(payload, privateKey)
	if err != nil {
		panic(err)
	}

	fmt.Print(jws)
}
EOF

if command -v go &> /dev/null; then
    GO_JWS=$(cd go && go run cmd/compare/sign_shared.go)
elif command -v docker &> /dev/null; then
    GO_JWS=$(docker run --rm -v "$PWD/go":/app -w /app golang:alpine go run cmd/compare/sign_shared.go)
else
    echo "Error: Neither 'go' nor 'docker' found."
    exit 1
fi

echo "Go JWS: ${GO_JWS}"

# 5. Run Rust implementation
# We'll create a small Rust example that does the same
echo "Running Rust implementation..."
cat <<EOF > rust/examples/sign_shared.rs
use rust_firmador_dte_sv::models::CertificadoMH;
use rsa::{pkcs1::DecodeRsaPrivateKey, pkcs1::EncodeRsaPrivateKey, pkcs8::DecodePrivateKey, pkcs8::EncodePrivateKey, RsaPrivateKey};
use base64::Engine;
use std::fs;

fn main() {
    // Read PEM
    let pem_str = fs::read_to_string("shared_private_key.pem").expect("read pem");
    // Try PKCS1 first, then PKCS8
    let private_key = match RsaPrivateKey::from_pkcs1_pem(&pem_str) {
        Ok(k) => k,
        Err(_) => RsaPrivateKey::from_pkcs8_pem(&pem_str).expect("parse pem as pkcs8"),
    };
    
    // Convert to PKCS8 Base64 to simulate the XML content
    let pkcs8_doc = private_key.to_pkcs8_der().expect("to pkcs8");
    let pkcs8_base64 = base64::engine::general_purpose::STANDARD.encode(pkcs8_doc.as_bytes());

    let mut cert = CertificadoMH::default();
    cert.private_key.encodied = pkcs8_base64;

    // Payload (using serde_json::json! to ensure map behavior)
    let payload = serde_json::json!({
        "sub": "1234567890",
        "name": "John Doe",
        "iat": 1516239022
    });

    // Convert to PKCS1 DER for jsonwebtoken
    let pkcs1_der = private_key.to_pkcs1_der().expect("to pkcs1");
    let encoding_key = jsonwebtoken::EncodingKey::from_rsa_der(pkcs1_der.as_bytes());
    
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS512);
    header.typ = None;

    let jws = jsonwebtoken::encode(&header, &payload, &encoding_key).expect("sign");
    print!("{}", jws);
}
EOF

RUST_JWS=$(cd rust && cargo run --quiet --example sign_shared)
echo "Rust JWS: ${RUST_JWS}"

# 6. Run TypeScript implementation
echo "Running TypeScript implementation..."
if command -v npm &> /dev/null; then
    # Ensure dependencies are installed (quietly)
    (cd typescript && npm install --silent)
    TS_JWS=$(cd typescript && npx ts-node src/verify.ts)
    echo "TS JWS: ${TS_JWS}"
else
    echo "Error: npm not found."
    exit 1
fi

# 7. Run Java implementation
echo "Running Java implementation..."
if command -v mvn &> /dev/null; then
    # Build quietly
    (cd java && mvn clean package -DskipTests -q)
    # Run the shaded jar
    JAVA_JWS=$(java -jar java/target/firmador-dte-sv-1.0.0.jar)
    echo "Java JWS: ${JAVA_JWS}"
else
    echo "Error: mvn (Maven) not found."
    exit 1
fi

# 8. Compare
echo ""
if [ "$GO_JWS" == "$RUST_JWS" ] && [ "$GO_JWS" == "$TS_JWS" ] && [ "$GO_JWS" == "$JAVA_JWS" ]; then
    echo "SUCCESS: All signatures match perfectly!"
else
    echo "FAILURE: Signatures differ."
    echo "Go:   $GO_JWS"
    echo "Rust: $RUST_JWS"
    echo "TS:   $TS_JWS"
    echo "Java: $JAVA_JWS"
    exit 1
fi

# Cleanup
rm shared_private_key.pem shared_private_key.der go/cmd/compare/sign_shared.go rust/examples/sign_shared.rs "${CERT_FILE}" go/shared_private_key.pem rust/shared_private_key.pem
