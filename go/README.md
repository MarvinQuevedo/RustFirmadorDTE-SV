# Firmador para Factura Electrónica en El Salvador (Versión Go)

Esta es la implementación original en **Go** del firmador de documentos electrónicos.

## Características

- **Implementación en Go**: Utiliza `go-jose/v3`.
- **Estructura**:
    - `cmd/`: Comandos y utilidades.
    - `jwsutils/`: Lógica de firma JWS.
    - `models/`: Estructuras de datos (CertificadoMH, etc.).

## Instalación

```shell
cd go
go get
```

## Uso

Esta versión sirve como referencia para validar la implementación en Rust.
