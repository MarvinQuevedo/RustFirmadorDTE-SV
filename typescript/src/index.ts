import * as jwt from 'jsonwebtoken';

/**
 * Ordena recursivamente las claves de un objeto alfabéticamente.
 * Esto es necesario para coincidir con la serialización por defecto de Go (encoding/json) y Rust (serde_json con BTreeMap).
 */
function sortObject(obj: any): any {
    if (typeof obj !== 'object' || obj === null) return obj;
    if (Array.isArray(obj)) return obj.map(sortObject);
    return Object.keys(obj).sort().reduce((result: any, key) => {
        result[key] = sortObject(obj[key]);
        return result;
    }, {});
}

/**
 * Firma un payload DTE utilizando RS512 y ajustando los headers para compatibilidad con MH.
 * @param payload Objeto JSON con los datos a firmar.
 * @param privateKey Clave privada en formato PEM o Buffer.
 * @returns El JWS (JSON Web Signature) generado.
 */
export function signDTE(payload: object, privateKey: string | Buffer): string {
    const signOptions: jwt.SignOptions = {
        algorithm: 'RS512',
        header: {
            alg: 'RS512',
            typ: undefined
        } as any
        // Nota: Si pasamos un string como payload, jsonwebtoken NO añade timestamp automáticamente,
        // por lo que 'noTimestamp' no es necesario (y de hecho lanza error si se usa con string).
    };

    // 1. Ordenar claves alfabéticamente
    const sortedPayload = sortObject(payload);
    
    // 2. Serializar a string JSON
    const payloadString = JSON.stringify(sortedPayload);

    return jwt.sign(payloadString, privateKey, signOptions);
}
