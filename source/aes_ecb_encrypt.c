#include "aes_ecb.h"
#include <memory.h>


void SubBytes(AES_ECB *cipher) {
    if (!cipher)
        return;
    
    unsigned char *block = cipher->state.block;

    for (uint8_t cell = 0; cell < AES_ECB_BLOCK_SIZE_BYTE; cell++)
        block[cell] = _aes_ecb_sbox[block[cell]];
}


void ShiftRows(AES_ECB *cipher) {
    if (!cipher)
        return;

    unsigned char *block = cipher->state.block;
    unsigned char t;
    
    t = block[1];
    block[1] = block[5];
    block[5] = block[9];
    block[9] = block[13];
    block[13] = t;

    block[2] ^= block[10];
    block[10] ^= block[2];
    block[2] ^= block[10];

    block[14] ^= block[6];
    block[6] ^= block[14];
    block[14] ^= block[6];


    t = block[15];
    block[15] = block[11];
    block[11] = block[7];
    block[7] = block[3];
    block[3] = t;
}


void MixColumns(AES_ECB *cipher) {
    if (!cipher)
        return;

    unsigned char r[4];
    unsigned char a[4];
    unsigned char b[4];
    unsigned char h;

    for (uint8_t cnt = 0; cnt < 16; cnt += 4) {
        memcpy(r, (cipher->state.block + cnt), 4);

        for (uint8_t c = 0; c < 4; c++) {
            a[c] = r[c];
            h = r[c] >> 7;
            b[c] = r[c] << 1;
            b[c] ^= h * 0x1B;
        }

        r[0] = b[0] ^ a[3] ^ a[2] ^ b[1] ^ a[1];
        r[1] = b[1] ^ a[0] ^ a[3] ^ b[2] ^ a[2];
        r[2] = b[2] ^ a[1] ^ a[0] ^ b[3] ^ a[3];
        r[3] = b[3] ^ a[2] ^ a[1] ^ b[0] ^ a[0];
        
        memcpy((cipher->state.block + cnt), r, 4);
    }
}


void AES_Encrypt(AES_ECB *cipher, const unsigned char *msg) {
    if (!cipher || !msg)
        return;

    memcpy(cipher->state.block, msg, AES_ECB_BLOCK_SIZE_BYTE);
    AddRoundKey(cipher, 0);

    for (uint8_t round = 1; round < AES_ECB_KEY_ROUNDS - 1; round++) {
        SubBytes(cipher);
        ShiftRows(cipher);
        MixColumns(cipher);
        AddRoundKey(cipher, round);
    }

    SubBytes(cipher);
    ShiftRows(cipher);
    AddRoundKey(cipher, AES_ECB_KEY_ROUNDS - 1);
}