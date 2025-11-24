# Firmador para Factura Electrónica en El Salvador (Versión TypeScript)

Esta es una implementación en **TypeScript** del firmador de documentos electrónicos, utilizada principalmente para validación cruzada y como referencia para entornos Node.js.

## Características

- **Implementación en TypeScript**: Utiliza `jsonwebtoken`.
- **Compatibilidad**: Genera firmas idénticas a las versiones de Go y Rust.

## Instalación

```shell
cd typescript
npm install
```

## Uso

```shell
# Ejecutar el script de verificación
npx ts-node src/verify.ts
```
