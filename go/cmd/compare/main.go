package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"

	"firmador/factured.com/jwsutils"
)

func main() {
	// 1. Generate Key
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}

	// Save Key
	privBytes := x509.MarshalPKCS1PrivateKey(privateKey)
	pemBlock := &pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: privBytes,
	}
	f, err := os.Create("private_key.pem")
	if err != nil {
		panic(err)
	}
	pem.Encode(f, pemBlock)
	f.Close()

	// 2. Payload
	// Use json.Marshal to ensure keys are sorted, matching Rust's serde_json default behavior.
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

	// 3. Sign
	jws, err := jwsutils.SignWithGoJOSE(payload, privateKey)
	if err != nil {
		panic(err)
	}

	// 4. Save JWS
	err = os.WriteFile("go.jws", []byte(jws), 0644)
	if err != nil {
		panic(err)
	}

	fmt.Println("Go JWS generated")
    fmt.Println(jws)
}
