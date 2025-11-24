# Firmador para Factura Electrónica en El Salvador (Versión Rust)

Herramienta diseñada específicamente para firmar documentos de factura electrónica en El Salvador, siguiendo los estándares y requisitos establecidos por el Ministerio de Hacienda (MH). Esta es una reimplementación en **Rust** de la solución original, diseñada para ofrecer máximo rendimiento, seguridad y eficiencia de recursos.

## Características Principales

- **Diseñado para El Salvador**: Cumple con todas las regulaciones y requisitos específicos de factura electrónica del Ministerio de Hacienda de El Salvador.
- **Implementación en Rust**: Aprovecha la seguridad de memoria y el rendimiento nativo de Rust.
- **Firmas JWS/JWT**: Utiliza librerías robustas (`jsonwebtoken`, `rsa`) para generar firmas RS512 compatibles con el MH.
- **Compatibilidad**: Genera firmas idénticas (byte-for-byte) a la implementación de referencia en Go.
- **Servidor Web Integrado**: Incluye un servidor API REST basado en **Axum** para facilitar la integración con otros sistemas.
- **Lectura de Certificados**: Capacidad para leer y procesar certificados en formato XML proporcionados por el MH.

## Uso del Firmador

Para instrucciones detalladas sobre cómo usar el firmador para facturas electrónicas en El Salvador, visite el sitio oficial Facturación Electronica: [informacion tecnica y funcional](https://factura.gob.sv/informacion-tecnica-y-funcional/).

## Instalación y Ejecución

### Prerrequisitos

- [Rust](https://www.rust-lang.org/tools/install) (cargo) instalado.

### Compilación

```shell
# Clone el repositorio
git clone https://github.com/snaven10/RustFirmadorDTE-SV

# Entre al directorio del proyecto
cd RustFirmadorDTE-SV

# Compile el proyecto en modo release
cargo build --release
```

### Ejecución del Servidor

```shell
# Ejecute el binario compilado
./target/release/rust_firmador_dte_sv

# O ejecute directamente con cargo
cargo run --release
```

El servidor se iniciará por defecto en el puerto configurado (usualmente 8080).

## API Endpoints

### `POST /firmardocumento`

Firma un documento JSON DTE.

**Body:**
```json
{
  "nit": "06140101010000",
  "activo": true,
  "passwordPri": "su_password",
  "dteJson": { ... objeto DTE ... }
}
```

**Respuesta:**
```json
{
  "status": "success",
  "body": "eyJhbGciOiJSUzUxMiJ9..."
}
```

## Pruebas

El proyecto incluye una suite de pruebas unitarias y de integración.

```shell
# Ejecutar todas las pruebas
cargo test
```

También incluye un script de verificación (`verify_signatures.sh`) que compara la salida con la implementación de referencia en Go para asegurar compatibilidad total.

## Contribuciones

Las contribuciones son bienvenidas. Si encuentra algún error o desea agregar alguna mejora específica para El Salvador, no dude en hacer un pull request o abrir un issue.
