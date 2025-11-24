import * as fs from 'fs';
import * as path from 'path';
import { signDTE } from './index';

const PRIVATE_KEY_PATH = path.join(__dirname, '../../shared_private_key.pem');

function main() {
    try {
        if (!fs.existsSync(PRIVATE_KEY_PATH)) {
            console.error(`Private key not found at ${PRIVATE_KEY_PATH}`);
            process.exit(1);
        }

        const privateKey = fs.readFileSync(PRIVATE_KEY_PATH);

        // Payload must be constructed with keys in alphabetical order to match Go's default sorting
        const payload = {
            iat: 1516239022,
            name: "John Doe",
            sub: "1234567890"
        };

        // Sign using the library function
        const token = signDTE(payload, privateKey);
        
        process.stdout.write(token);

    } catch (error) {
        console.error("Error signing document:", error);
        process.exit(1);
    }
}

main();
