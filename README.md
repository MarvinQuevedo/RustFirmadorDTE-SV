# Firmador DTE El Salvador - Proyecto de Migración

Este repositorio contiene dos implementaciones del firmador de documentos electrónicos para el Ministerio de Hacienda de El Salvador.

## Estructura del Proyecto

- **[`rust/`](./rust/)**: **(Recomendado)** La nueva implementación en Rust. Más rápida, segura y con servidor web Axum integrado.
- **[`go/`](./go/)**: La implementación original en Go. Se mantiene como referencia y para validación cruzada.
- **[`typescript/`](./typescript/)**: Implementación en TypeScript/Node.js. Útil para entornos JS y validación adicional.
- **[`java/`](./java/)**: Implementación en Java (Maven). Útil para entornos empresariales JVM.

## Scripts de Utilidad

- `verify_signatures.sh`: Script para verificar que las cuatro implementaciones (Go, Rust, TypeScript, Java) generan firmas idénticas (byte-for-byte) utilizando una clave compartida.

## Migración

El proyecto ha sido migrado exitosamente de Go a Rust. La versión de Rust es totalmente compatible con los formatos de entrada y salida de la versión de Go.
