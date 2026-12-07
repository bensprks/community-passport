pragma circom 2.2.0;

include "sha256_bytes.circom";

template InBits(BITS) {
    signal input value;
    signal bit[BITS];
    var reconstructed = 0;
    for (var i = 0; i < BITS; i++) {
        bit[i] <-- (value >> i) & 1;
        bit[i] * (bit[i] - 1) === 0;
        reconstructed += bit[i] * (1 << i);
    }
    value === reconstructed;
}

// Benchmark only. The modulus is fixed per circuit. Inputs are little-endian
// base-2048 limbs. The coefficient checks are integer equalities because
// 187 * 2047^2 + 2048 * 2^19 + 2^19 + 2047 < the KoalaBear modulus.
template RsaReduction(N, MODULUS, SQUARE) {
    var BASE = 2048;
    var OFFSET = 1 << 19;
    signal input left[N];
    signal input right[N];
    signal input quotient[N];
    signal input remainder[N];
    signal input carry[2 * N - 2];

    component quotientBits[N];
    component remainderBits[N];
    for (var i = 0; i < N; i++) {
        quotientBits[i] = InBits(11);
        quotientBits[i].value <== quotient[i];
        remainderBits[i] = InBits(11);
        remainderBits[i].value <== remainder[i];
    }
    component carryBits[2 * N - 2];
    for (var i = 0; i < 2 * N - 2; i++) {
        carryBits[i] = InBits(20);
        carryBits[i].value <== carry[i];
    }

    signal product[N][N];
    for (var i = 0; i < N; i++) {
        for (var j = 0; j < N; j++) {
            if (SQUARE == 1 && j < i) {
                product[i][j] <== product[j][i];
            } else {
                product[i][j] <== left[i] * right[j];
            }
        }
    }
    for (var k = 0; k < 2 * N - 1; k++) {
        var lhs = 0;
        var rhs = 0;
        for (var i = 0; i < N; i++) {
            var j = k - i;
            if (j >= 0 && j < N) {
                lhs += product[i][j];
                rhs += MODULUS[i] * quotient[j];
            }
        }
        if (k < N) {
            rhs += remainder[k];
        }
        if (k > 0) {
            lhs += carry[k - 1] - OFFSET;
        }
        if (k < 2 * N - 2) {
            rhs += BASE * (carry[k] - OFFSET);
        }
        lhs === rhs;
    }
}

// Measures verification of PKCS#1 v1.5 RSA-2048/SHA-256 on a fixed-size
// synthetic header, including checking the public challenge at a fixed offset.
// This relation does not implement RFC 6376 parsing or mailbox authorization.
template RsaSubject(HEADER_BYTES, MODULUS, ENCODED_PREFIX, OFFSET, LENGTH) {
    var N = 187;
    signal input headerBits[HEADER_BYTES * 8];
    signal input challenge[LENGTH];
    signal input signature[N];
    signal input quotients[17][N];
    signal input remainders[17][N];
    signal input carries[17][2 * N - 2];

    component sha = Sha256Bytes(HEADER_BYTES);
    for (var i = 0; i < HEADER_BYTES * 8; i++) {
        headerBits[i] * (headerBits[i] - 1) === 0;
        sha.in[i] <== headerBits[i];
    }
    for (var i = 0; i < LENGTH; i++) {
        var byteValue = 0;
        for (var j = 0; j < 8; j++) {
            byteValue += headerBits[(OFFSET + i) * 8 + j] * (1 << (7 - j));
        }
        challenge[i] === byteValue;
    }

    component signatureBits[N];
    for (var i = 0; i < N; i++) {
        signatureBits[i] = InBits(i == N - 1 ? 2 : 11);
        signatureBits[i].value <== signature[i];
    }
    component step[17];
    for (var i = 0; i < 17; i++) {
        step[i] = RsaReduction(N, MODULUS, i < 16 ? 1 : 0);
        for (var j = 0; j < N; j++) {
            step[i].left[j] <== i == 0 ? signature[j] : remainders[i - 1][j];
            step[i].right[j] <== i == 0 || i == 16 ? signature[j] : remainders[i - 1][j];
            step[i].quotient[j] <== quotients[i][j];
            step[i].remainder[j] <== remainders[i][j];
        }
        for (var j = 0; j < 2 * N - 2; j++) {
            step[i].carry[j] <== carries[i][j];
        }
    }

    // Compare the entire encoded RSA message, including the v1.5 padding,
    // DER DigestInfo prefix, and the SHA-256 digest computed in the circuit.
    for (var limb = 0; limb < N; limb++) {
        var expected = ENCODED_PREFIX[limb];
        for (var bit = 0; bit < 11; bit++) {
            var position = limb * 11 + bit;
            if (position < 256) {
                expected += sha.out[255 - position] * (1 << bit);
            }
        }
        remainders[16][limb] === expected;
    }
}
