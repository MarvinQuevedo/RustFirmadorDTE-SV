package com.factured.firmadordte;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.RSASSASigner;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;

import java.io.FileReader;
import java.io.IOException;
import java.security.PrivateKey;
import java.util.Map;

public class Firmador {

    /**
     * Lee una clave privada desde un archivo PEM.
     */
    public static PrivateKey readPrivateKey(String filePath) throws IOException {
        try (PEMParser pemParser = new PEMParser(new FileReader(filePath))) {
            Object object = pemParser.readObject();
            JcaPEMKeyConverter converter = new JcaPEMKeyConverter();
            
            if (object instanceof PrivateKeyInfo) {
                return converter.getPrivateKey((PrivateKeyInfo) object);
            } else if (object instanceof org.bouncycastle.openssl.PEMKeyPair) {
                return converter.getPrivateKey(((org.bouncycastle.openssl.PEMKeyPair) object).getPrivateKeyInfo());
            } else {
                throw new IllegalArgumentException("Formato de clave no soportado: " + object.getClass());
            }
        }
    }

    /**
     * Firma un payload asegurando el orden alfabético de las claves y la configuración correcta del header.
     */
    public static String signDTE(Map<String, Object> payloadMap, PrivateKey privateKey) throws Exception {
        // 1. Serializar JSON con claves ordenadas alfabéticamente
        ObjectMapper mapper = new ObjectMapper();
        mapper.configure(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS, true);
        String jsonPayload = mapper.writeValueAsString(payloadMap);

        // 2. Crear el Signer
        JWSSigner signer = new RSASSASigner(privateKey);

        // 3. Configurar Header (RS512 y sin "typ")
        // Nimbus añade "typ": "JWT" por defecto si usamos JWSHeader.Builder normal?
        // Vamos a verificar. JWSHeader por defecto no tiene typ a menos que se setee.
        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS512)
                .type(null) // Explicito null para asegurar que no se envíe
                .build();

        // 4. Crear el objeto JWS
        JWSObject jwsObject = new JWSObject(header, new Payload(jsonPayload));

        // 5. Firmar
        jwsObject.sign(signer);

        // 6. Serializar
        return jwsObject.serialize();
    }
}
