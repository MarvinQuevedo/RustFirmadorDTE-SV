package com.factured.firmadordte;

import java.io.File;
import java.security.PrivateKey;
import java.util.HashMap;
import java.util.Map;

public class Verify {
    public static void main(String[] args) {
        try {
            String privateKeyPath = "../../shared_private_key.pem";
            File keyFile = new File(privateKeyPath);
            
            if (!keyFile.exists()) {
                // Try local path if running from root or java dir
                privateKeyPath = "shared_private_key.pem";
                keyFile = new File(privateKeyPath);
                if (!keyFile.exists()) {
                    // Try one level up
                    privateKeyPath = "../shared_private_key.pem";
                    keyFile = new File(privateKeyPath);
                }
            }

            if (!keyFile.exists()) {
                System.err.println("Private key not found.");
                System.exit(1);
            }

            PrivateKey privateKey = Firmador.readPrivateKey(keyFile.getAbsolutePath());

            // Payload: {"iat":1516239022,"name":"John Doe","sub":"1234567890"}
            Map<String, Object> payload = new HashMap<>();
            payload.put("iat", 1516239022);
            payload.put("name", "John Doe");
            payload.put("sub", "1234567890");

            String jws = Firmador.signDTE(payload, privateKey);
            System.out.print(jws);

        } catch (Exception e) {
            e.printStackTrace();
            System.exit(1);
        }
    }
}
