#include "aes_ecb.h"
#include <memory.h>


unsigned char gmul(unsigned char a, unsigned char b) {
    unsigned char p = 0;
    unsigned char hi_bit_set;
    for (int i = 0; i < 8; i++) {
        if (b & 1)
            p ^= a;
        hi_bit_set = a & 0x80;
        a <<= 1;
        if (hi_bit_set)
            a ^= 0x1B;
        b >>= 1;
    }
    return p;
}


void InvSubBytes(AES_ECB *cipher) {
    if (!cipher)
        return;

    unsigned char *block = cipher->state.block;

    for (uint8_t i = 0; i < AES_ECB_BLOCK_SIZE_BYTE; i++)
        block[i] = _aes_ecb_rsbox[block[i]];
}


void InvShiftRows(AES_ECB *cipher) {
    if (!cipher)
        return;

    unsigned char *block = cipher->state.block;
    unsigned char t;

    t = block[13];
    block[13] = block[9];
    block[9]  = block[5];
    block[5]  = block[1];
    block[1]  = t;

    block[2] ^= block[10];
    block[10] ^= block[2];
    block[2] ^= block[10];

    block[6] ^= block[14];
    block[14] ^= block[6];
    block[6] ^= block[14];

    t = block[3];
    block[3]  = block[7];
    block[7]  = block[11];
    block[11] = block[15];
    block[15] = t;
}


void InvMixColumns(AES_ECB *cipher) {
    if (!cipher)
        return;

    unsigned char *s = cipher->state.block;
    unsigned char col[4];

    for (int c = 0; c < 16; c += 4) {
        col[0] = s[c];
        col[1] = s[c + 1];
        col[2] = s[c + 2];
        col[3] = s[c + 3];

        s[c]     = gmul(col[0], 14) ^ gmul(col[1], 11) ^ gmul(col[2], 13) ^ gmul(col[3], 9);
        s[c + 1] = gmul(col[0], 9)  ^ gmul(col[1], 14) ^ gmul(col[2], 11) ^ gmul(col[3], 13);
        s[c + 2] = gmul(col[0], 13) ^ gmul(col[1], 9)  ^ gmul(col[2], 14) ^ gmul(col[3], 11);
        s[c + 3] = gmul(col[0], 11) ^ gmul(col[1], 13) ^ gmul(col[2], 9)  ^ gmul(col[3], 14);
    }
}


void AES_Decrypt(AES_ECB *cipher, const unsigned char *msg) {
    if (!cipher || !msg)
        return;

    memcpy(cipher->state.block, msg, AES_ECB_BLOCK_SIZE_BYTE);

    AddRoundKey(cipher, AES_ECB_KEY_ROUNDS - 1);

    for (int8_t round = AES_ECB_KEY_ROUNDS - 2; round >= 0; round--) {
        InvShiftRows(cipher);
        InvSubBytes(cipher);
        AddRoundKey(cipher, round);

        if (round > 0)
            InvMixColumns(cipher);
    }
}
