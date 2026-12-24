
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



// function mod(value, modulus = p) {
//     value = BigInt(value);
//     modulus = BigInt(modulus);

//     return ((value % modulus) + modulus) % modulus;
// }

function mod(value, modulus = p) {
    if (typeof value !== "bigint") {
        console.log("Received value:", value);
        console.log("Received type:", typeof value);
        console.trace("mod() called from:");
        throw new Error("Invalid value passed to mod()");
    }

    return ((value % modulus) + modulus) % modulus;
}

function modInverse(value, modulus = p) {

    let oldR = mod(value, modulus);
    let r = modulus;

    let oldS = 1n;
    let s = 0n;

    while (r !== 0n) {

        let q = oldR / r;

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

    let x = mod(lambda * lambda - P.x - Q.x);

    let y = mod(lambda * (P.x - x) - P.y);

    return { x, y };
}


function scalarMultiply(point, n) {

    let result = null;
    let current = point;

    while (n > 0n) {

        if (n % 2n === 1n) {
            result = pointAdd(result, current);
        }

        current = pointAdd(current, current);

        n = n / 2n;
    }

    return result;
}


function isValidPoint(point) {

    if (!point || point === null) return false;

    if (point.x < 0n || point.x >= p) return false;
    if (point.y < 0n || point.y >= p) return false;

    let left = mod(point.y * point.y);

    let right = mod(
        point.x * point.x * point.x +
        a * point.x +
        b
    );

    return left === right;
}


function generatePrivateKey() {

    return BigInt(
        Math.floor(Math.random() * 1000000) + 1
    );
}

function generateKeys() {

    const privateKey = generatePrivateKey();

    const publicKey = scalarMultiply(G, privateKey);

    return {
        publicKey,
        privateKey
    };
}


function encrypt(messagePoint, receiverPublicKey, k) {

    if (!isValidPoint(messagePoint)) {
        throw new Error("Invalid message point");
    }

    if (!isValidPoint(receiverPublicKey)) {
        throw new Error("Invalid receiver public key");
    }

    if (k <= 0n || k >= order) {
        throw new Error("Invalid ephemeral key");
    }

    // C1 = kG
    const c1 = scalarMultiply(G, k);

    // Shared key = kPu
    const sharedKey = scalarMultiply(receiverPublicKey, k);

    // C2 = M + kPu
    const c2 = pointAdd(messagePoint, sharedKey);

    return { c1, c2 };
}


function decrypt(cipherText, privateKey) {

    if (!cipherText || !cipherText.c1 || !cipherText.c2) {
        throw new Error("Invalid ciphertext");
    }

    if (!isValidPoint(cipherText.c1) ||
        !isValidPoint(cipherText.c2)) {
        throw new Error("Invalid ciphertext points");
    }

    if (privateKey <= 0n || privateKey >= order) {
        throw new Error("Invalid private key");
    }

    const sharedKey = scalarMultiply(
        cipherText.c1,
        privateKey
    );

    
    const negativeKey = {
        x: sharedKey.x,
        y: mod(-sharedKey.y)
    };

    // M = C2 - nC1
    return pointAdd(cipherText.c2, negativeKey);
}




module.exports = {
    generateKeys,
    encrypt,
    decrypt
};