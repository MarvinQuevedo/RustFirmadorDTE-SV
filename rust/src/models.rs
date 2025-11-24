use serde::{Deserialize, Serialize};

/// Estructura principal que representa el Certificado del Ministerio de Hacienda (MH).
/// Contiene la información del certificado, claves pública y privada, y estado de validez.
#[derive(Debug, Serialize, Deserialize, Default)]
pub struct CertificadoMH {
    /// Identificador único del certificado.
    #[serde(rename = "_id")]
    pub id: String,
    /// Indica si el certificado está activo ("true" o "false").
    pub activo: String,
    /// Detalles del certificado X.509.
    pub certificado: Certificado,
    /// Información de la clave privada (si aplica).
    #[serde(rename = "clavePri")]
    pub clave_pri: Clave,
    /// Información de la clave pública.
    #[serde(rename = "clavePub")]
    pub clave_pub: Clave,
    /// Fecha de baja del certificado.
    #[serde(rename = "fechaDebaja")]
    pub fecha_debaja: Fecha,
    /// Fecha de verificación del certificado.
    #[serde(rename = "fechaVerificacion")]
    pub fecha_verificacion: Fecha,
    /// Número de Identificación Tributaria (NIT) asociado.
    pub nit: String,
    /// Estructura que contiene la clave privada codificada.
    #[serde(rename = "privateKey")]
    pub private_key: Key,
    /// Estructura que contiene la clave pública.
    #[serde(rename = "publicKey")]
    pub public_key: Key,
    /// Estado de verificación del certificado.
    pub verificado: Verificado,
}

/// Detalles internos del certificado.
#[derive(Debug, Serialize, Deserialize, Default)]
pub struct Certificado {
    #[serde(rename = "basicEstructure")]
    pub basic_estructure: BasicEstructure,
    pub extensions: Extensions,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct BasicEstructure {
    pub issuer: Issuer,
    pub serial: String,
    #[serde(rename = "signatureAlgorithm")]
    pub signature_algorithm: SignatureAlgorithm,
    pub subject: Subject,
    #[serde(rename = "subjectPublicKeyInfo")]
    pub subject_public_key_info: SubjectPublicKeyInfo,
    pub validity: Validity,
    pub version: String,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct Issuer {
    #[serde(rename = "commonName")]
    pub common_name: String,
    #[serde(rename = "countryName")]
    pub country_name: String,
    #[serde(rename = "localilyName")]
    pub localily_name: String,
    #[serde(rename = "organizationIdentifier")]
    pub organization_identifier: String,
    #[serde(rename = "organizationalName")]
    pub organizational_name: String,
    #[serde(rename = "organizationalUnit")]
    pub organizational_unit: String,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct SignatureAlgorithm {
    pub algorithm: String,
    pub parameters: Parameters,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct Subject {
    #[serde(rename = "commonName")]
    pub common_name: String,
    #[serde(rename = "countryName")]
    pub country_name: String,
    pub description: String,
    #[serde(rename = "givenName")]
    pub given_name: String,
    #[serde(rename = "organizationIdentifier")]
    pub organization_identifier: String,
    #[serde(rename = "organizationName")]
    pub organization_name: String,
    #[serde(rename = "organizationUnitName")]
    pub organization_unit_name: String,
    pub surname: String,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct SubjectPublicKeyInfo {
    #[serde(rename = "algorithmIdenitifier")]
    pub algorithm_idenitifier: AlgorithmIdenitifier,
    #[serde(rename = "subjectPublicKey")]
    pub subject_public_key: String,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct AlgorithmIdenitifier {
    pub algorithm: String,
    pub parameters: Parameters,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct Validity {
    #[serde(rename = "notAfter")]
    pub not_after: String,
    #[serde(rename = "notBefore")]
    pub not_before: String,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct Extensions {
    #[serde(rename = "authorityInfoAccess")]
    pub authority_info_access: AuthorityInfoAccess,
    #[serde(rename = "authorityKeyIdentifier")]
    pub authority_key_identifier: AuthorityKeyIdentifier,
    #[serde(rename = "basicConstraints")]
    pub basic_constraints: BasicConstraints,
    #[serde(rename = "certificatePolicies")]
    pub certificate_policies: CertificatePolicies,
    #[serde(rename = "crlDistributionPoint")]
    pub crl_distribution_point: CrlDistributionPoint,
    #[serde(rename = "extendedKeyUsage")]
    pub extended_key_usage: ExtendedKeyUsage,
    #[serde(rename = "keyUsage")]
    pub key_usage: KeyUsage,
    #[serde(rename = "qualifiedCertificateStatements")]
    pub qualified_certificate_statements: QualifiedCertificateStatements,
    #[serde(rename = "subjectAlternativeNames")]
    pub subject_alternative_names: SubjectAlternativeNames,
    #[serde(rename = "subjectKeyIdentifier")]
    pub subject_key_identifier: SubjectKeyIdentifier,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct Key {
    pub algorithm: String,
    pub clave: String,
    pub encodied: String,
    pub format: String,
    #[serde(rename = "keyType")]
    pub key_type: String,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct AuthorityInfoAccess {
    #[serde(rename = "accessDescription")]
    pub access_description: AccessDescriptionContainer,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct AccessDescriptionContainer {
    #[serde(rename = "accessDescription")]
    pub access_description: AccessDescription,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct AccessDescription {
    #[serde(rename = "accessLocation")]
    pub access_location: AccessLocation,
    #[serde(rename = "accessMethod")]
    pub access_method: AccessMethod,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct AccessLocation {
    #[serde(rename = "accessLocation")]
    pub access_location: String,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct AccessMethod {
    // Empty in Go
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct AuthorityKeyIdentifier {
    #[serde(rename = "keyIdentifier")]
    pub key_identifier: String,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct BasicConstraints {
    pub ca: String,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct CertificatePolicies {
    #[serde(rename = "policyInformations")]
    pub policy_informations: PolicyInformations,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct PolicyInformations {
    // Empty in Go
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct CrlDistributionPoint {
    #[serde(rename = "distributionPoint")]
    pub distribution_point: DistributionPointContainer,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct DistributionPointContainer {
    #[serde(rename = "distributionPoint")]
    pub distribution_point: String,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct ExtendedKeyUsage {
    #[serde(rename = "clientAuth")]
    pub client_auth: ClientAuth,
    #[serde(rename = "emailProtection")]
    pub email_protection: EmailProtection,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct ClientAuth {
    // Empty in Go
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct EmailProtection {
    // Empty in Go
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct KeyUsage {
    #[serde(rename = "contentCommintment")]
    pub content_commintment: String,
    #[serde(rename = "crlSignature")]
    pub crl_signature: String,
    #[serde(rename = "dataEncipherment")]
    pub data_encipherment: String,
    #[serde(rename = "decipherOnly")]
    pub decipher_only: String,
    #[serde(rename = "digitalSignature")]
    pub digital_signature: String,
    #[serde(rename = "encipherOnly")]
    pub encipher_only: String,
    #[serde(rename = "keyAgreement")]
    pub key_agreement: String,
    #[serde(rename = "keyCertificateSignature")]
    pub key_certificate_signature: String,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct QualifiedCertificateStatements {
    #[serde(rename = "qcCompliance")]
    pub qc_compliance: QcCompliance,
    #[serde(rename = "qcEuRetentionPeriod")]
    pub qc_eu_retention_period: String,
    #[serde(rename = "qcPDS")]
    pub qc_pds: QcPDS,
    #[serde(rename = "qcType")]
    pub qc_type: String,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct QcCompliance {
    // Empty in Go
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct QcPDS {
    pub language: String,
    #[serde(rename = "pdsLocation")]
    pub pds_location: PdsLocation,
    pub url: String,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct PdsLocation {
    // Empty in Go
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct SubjectAlternativeNames {
    #[serde(rename = "rfc822Name")]
    pub rfc822_name: String,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct SubjectKeyIdentifier {
    #[serde(rename = "keyIdentifier")]
    pub key_identifier: String,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct Clave {
    // Empty in Go
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct Fecha {
    // Empty in Go
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct Verificado {
    // Empty in Go
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct Parameters {
    // Empty in Go
}

/// Filtro de entrada para la solicitud de firma de documentos.
/// Contiene las credenciales, el documento a firmar y otros metadatos.
#[derive(Debug, Serialize, Deserialize, Default)]
pub struct FirmarDocumentoFilter {
    /// Contraseña de la clave pública (si aplica).
    #[serde(rename = "passwordPub")]
    pub password_pub: String,
    /// Contraseña de la clave privada.
    #[serde(rename = "passwordPri")]
    pub password_pri: String,
    /// NIT del emisor.
    pub nit: String,
    /// Nombre del documento.
    #[serde(rename = "nombreDocumento")]
    pub nombre_documento: String,
    /// Nombre de la firma.
    #[serde(rename = "nombreFirma")]
    pub nombre_firma: String,
    /// Indica si se usa serialización compacta.
    #[serde(rename = "compactSerialization")]
    pub compact_serialization: String,
    /// El documento DTE en formato JSON.
    #[serde(rename = "dteJson")]
    pub dte_json: serde_json::Value,
    /// Representación en string del DTE (opcional/alternativo).
    pub dte: String,
    /// Estado activo.
    pub activo: bool,
    /// Ruta (opcional).
    pub path: String,
}
