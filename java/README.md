# Firmador para Factura Electrónica en El Salvador (Versión Java)

Esta es una implementación en **Java** del firmador de documentos electrónicos, utilizada principalmente para validación cruzada y como referencia para entornos JVM.

## Características

- **Implementación en Java**: Utiliza `nimbus-jose-jwt` para JWS y `jackson` para JSON.
- **Compatibilidad**: Genera firmas idénticas a las versiones de Go, Rust y TypeScript.
- **Gestión de Dependencias**: Utiliza Maven.

## Instalación

```shell
cd java
mvn clean install
```

## Uso

El proyecto genera un JAR ejecutable que firma un payload de prueba.

```shell
# Ejecutar el verificador
java -jar target/firmador-dte-sv-1.0.0.jar
```
