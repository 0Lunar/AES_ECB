#include "aes_ecb.h"
#include <malloc.h>
#include <memory.h>


AES_ECB *InitAES(const unsigned char key[AES_ECB_KEY_SIZE_BYTE]) {
    AES_ECB *cipher;

    cipher = (AES_ECB *)malloc(sizeof(AES_ECB));

    memset(cipher, 0, sizeof(AES_ECB));
    memcpy(cipher->roundKey[0], key, AES_ECB_KEY_SIZE_BYTE);

    return cipher;
}


void FreeAES(AES_ECB *cipher) {
    if (!cipher)
        return;

    free(cipher);
}


void AddRoundKey(AES_ECB *cipher) {
    if (!cipher)
        return;
    
    uint8_t round;
    unsigned char *block;
    unsigned char *key;

    round = cipher->round;
    block = cipher->state.block;
    key = cipher->roundKey[round];

    for (uint8_t cell = 0; cell < AES_ECB_BLOCK_SIZE_BYTE; cell++)
        key[cell] ^= block[cell];
    
    cipher->round++;
}


void SubBytes(AES_ECB *cipher) {
    if (!cipher)
        return;
    
    unsigned char *block = cipher->state.block;

    for (uint8_t cell = 0; cell < AES_ECB_BLOCK_SIZE; cell++)
        block[cell] = _aes_ecb_sbox[block[cell]];
}


void ShiftRows(AES_ECB *cipher) {
    if (!cipher)
        return;

    unsigned char *block = cipher->state.block;

    block[7] ^= block[6];
    block[6] ^= block[7];
    block[7] ^= block[6];
    block[7] ^= block[5];
    block[5] ^= block[7];
    block[7] ^= block[5];
    block[7] ^= block[4];
    block[4] ^= block[7];
    block[7] ^= block[4];

    block[9]  ^= block[11];
    block[11] ^= block[9];
    block[9]  ^= block[11];
    block[8]  ^= block[10];
    block[10] ^= block[8];
    block[8]  ^= block[10];


    block[12] ^= block[13];
    block[13] ^= block[12];
    block[12] ^= block[13];
    block[12] ^= block[14];
    block[14] ^= block[12];
    block[12] ^= block[14];
    block[12] ^= block[15];
    block[15] ^= block[12];
    block[12] ^= block[15];
}