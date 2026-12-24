
const crypto = require("crypto");

const p = BigInt(
    "0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F"
);

const a = 0n;
const b = 7n;

const G = {
    x: BigInt("0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798"),
    y: BigInt("0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8")
};

const order = BigInt(
    "0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141"
);

function mod(value, modulus = p) {
    return ((value % modulus) + modulus) % modulus;
}

function modInverse(value, modulus = p) {
    let oldR = mod(value, modulus);
    let r = modulus;
    let oldS = 1n;
    let s = 0n;

    while (r !== 0n) {
        const q = oldR / r;

        [oldR, r] = [r, oldR - q * r];
        [oldS, s] = [s, oldS - q * s];
    }

    if (oldR !== 1n) {
        throw new Error("Modular inverse does not exist");
    }

    return mod(oldS, modulus);
}

function pointAdd(P, Q) {
    if (P === null) return Q;
    if (Q === null) return P;

    if (P.x === Q.x && mod(P.y + Q.y) === 0n) {
        return null;
    }

    let lambda;

    if (P.x === Q.x && P.y === Q.y) {
        if (P.y === 0n) return null;

        lambda = mod(
            (3n * P.x * P.x + a) *
            modInverse(2n * P.y)
        );
    } else {
        lambda = mod(
            (Q.y - P.y) *
            modInverse(Q.x - P.x)
        );
    }

    const x = mod(lambda * lambda - P.x - Q.x);
    const y = mod(lambda * (P.x - x) - P.y);

    return { x, y };
}

function scalarMultiply(point, n) {
    if (n < 0n) {
        throw new Error("Scalar must not be negative");
    }

    let result = null;
    let current = point;

    while (n > 0n) {
        if (n % 2n === 1n) {
            result = pointAdd(result, current);
        }

        current = pointAdd(current, current);
        n /= 2n;
    }

    return result;
}

function isValidPoint(point) {
    if (!point) return false;

    if (point.x < 0n || point.x >= p) return false;
    if (point.y < 0n || point.y >= p) return false;

    return mod(point.y * point.y) ===
        mod(point.x ** 3n + a * point.x + b);
}

function generatePrivateKey() {
    let key;

    do {
        key = BigInt("0x" + crypto.randomBytes(32).toString("hex"));
    } while (key <= 0n || key >= order);

    return key;
}

function generateKeys() {
    const privateKey = generatePrivateKey();
    const publicKey = scalarMultiply(G, privateKey);

    return { publicKey, privateKey };
}


function encryptKey(aesKey, receiverPublicKey) {
    if (!Buffer.isBuffer(aesKey) || aesKey.length !== 32) {
        throw new Error("AES key must be 32 bytes");
    }

    if (!isValidPoint(receiverPublicKey)) {
        throw new Error("Invalid receiver public key");
    }

   
    const k = generatePrivateKey();

    const c1 = scalarMultiply(G, k);
    const sharedKey = scalarMultiply(receiverPublicKey, k);

    if (!sharedKey) {
        throw new Error("Invalid shared key");
    }

   
    const wrappingKey = crypto.createHash("sha256")
        .update(sharedKey.x.toString(16).padStart(64, "0"))
        .digest();

    
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", wrappingKey, iv);

    const encryptedKey = Buffer.concat([
        cipher.update(aesKey),
        cipher.final()
    ]);

    const tag = cipher.getAuthTag();

    return {
        c1: {
            x: c1.x.toString(16),
            y: c1.y.toString(16)
        },
        iv: iv.toString("hex"),
        encryptedKey: encryptedKey.toString("hex"),
        tag: tag.toString("hex")
    };
}

function decryptKey(cipherText, privateKey) {
    if (!cipherText || !cipherText.c1) {
        throw new Error("Invalid encrypted key");
    }

    if (privateKey <= 0n || privateKey >= order) {
        throw new Error("Invalid private key");
    }

    const c1 = {
        x: BigInt("0x" + cipherText.c1.x),
        y: BigInt("0x" + cipherText.c1.y)
    };

    if (!isValidPoint(c1)) {
        throw new Error("Invalid C1 point");
    }

    const sharedKey = scalarMultiply(c1, privateKey);

    const wrappingKey = crypto.createHash("sha256")
        .update(sharedKey.x.toString(16).padStart(64, "0"))
        .digest();

    const decipher = crypto.createDecipheriv(
        "aes-256-gcm",
        wrappingKey,
        Buffer.from(cipherText.iv, "hex")
    );

    decipher.setAuthTag(Buffer.from(cipherText.tag, "hex"));

    return Buffer.concat([
        decipher.update(Buffer.from(cipherText.encryptedKey, "hex")),
        decipher.final()
    ]);
}


function encrypt(message, receiverPublicKey) {
    if (typeof message !== "string") {
        throw new Error("Message must be a string");
    }

    const aesKey = crypto.randomBytes(32);
    const iv = crypto.randomBytes(12);

    const cipher = crypto.createCipheriv("aes-256-gcm", aesKey, iv);

    const encryptedText = Buffer.concat([
        cipher.update(message, "utf8"),
        cipher.final()
    ]);

    const tag = cipher.getAuthTag();

    const encryptedAESKey = encryptKey(aesKey, receiverPublicKey);

    return {
        encryptedAESKey,
        encryptedText: encryptedText.toString("hex"),
        iv: iv.toString("hex"),
        tag: tag.toString("hex")
    };
}

function decrypt(cipherText, privateKey) {
    const aesKey = decryptKey(cipherText.encryptedAESKey, privateKey);

    const decipher = crypto.createDecipheriv(
        "aes-256-gcm",
        aesKey,
        Buffer.from(cipherText.iv, "hex")
    );

    decipher.setAuthTag(Buffer.from(cipherText.tag, "hex"));

    const decryptedText = Buffer.concat([
        decipher.update(Buffer.from(cipherText.encryptedText, "hex")),
        decipher.final()
    ]);

    return decryptedText.toString("utf8");
}

module.exports = {
    generateKeys,
    encrypt,
    decrypt
};
