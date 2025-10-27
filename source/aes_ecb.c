#include "aes_ecb.h"
#include <malloc.h>
#include <memory.h>


static const uint8_t Rcon[11] = {
    0x00, 0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1B,0x36
};


AES_ECB *InitAES(const unsigned char key[AES_ECB_KEY_SIZE_BYTE]) {
    AES_ECB *cipher;

    if ((cipher = (AES_ECB *)malloc(sizeof(AES_ECB))) == NULL) {
        perror("Error allocating memory for AES_ECB");
        return NULL;
    }

    memset(cipher, 0, sizeof(AES_ECB));
    memcpy(cipher->roundKey[0], key, AES_ECB_KEY_SIZE_BYTE);
    KeyExpansion(cipher);

    return cipher;
}


void FreeAES(AES_ECB *cipher) {
    if (!cipher)
        return;

    free(cipher);
}



void KeyExpansion(AES_ECB *cipher) {
    if (!cipher)
        return;

    uint8_t temp[4];
    uint8_t i, k;

    for (i = 1; i < AES_ECB_KEY_ROUNDS; i++) {
        for (k = 0; k < 4; k++)
            temp[k] = cipher->roundKey[i - 1][AES_ECB_BLOCK_SIZE_BYTE - 4 + k];

        uint8_t t = temp[0];
        temp[0] = _aes_ecb_sbox[temp[1]] ^ Rcon[i];
        temp[1] = _aes_ecb_sbox[temp[2]];
        temp[2] = _aes_ecb_sbox[temp[3]];
        temp[3] = _aes_ecb_sbox[t];

        for (k = 0; k < 4; k++)
            cipher->roundKey[i][k] = cipher->roundKey[i - 1][k] ^ temp[k];

        for (k = 4; k < AES_ECB_BLOCK_SIZE_BYTE; k++)
            cipher->roundKey[i][k] = cipher->roundKey[i - 1][k] ^ cipher->roundKey[i][k - 4];
    }
}


void AddRoundKey(AES_ECB *cipher, uint8_t round) {
    if (!cipher)
        return;
    
    unsigned char *block;
    unsigned char *key;

    block = cipher->state.block;
    key = cipher->roundKey[round];

    for (uint8_t cell = 0; cell < AES_ECB_BLOCK_SIZE_BYTE; cell++)
        block[cell] ^= key[cell];
}


Ciphertext AES_ciphertext(AES_ECB *cipher) {
    if (!cipher)
        return *((Ciphertext *)0);

    return cipher->state;
}