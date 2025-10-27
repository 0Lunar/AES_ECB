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
    block[1]  = block[5];
    block[5]  = block[9];
    block[9]  = block[13];
    block[13] = t;

    t = block[2];
    block[2]  = block[10];
    block[10] = t;
    t = block[6];
    block[6]  = block[14];
    block[14] = t;

    t = block[3];
    block[3]  = block[15];
    block[15] = block[11];
    block[11] = block[7];
    block[7]  = t;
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


Ciphertext AES_ciphertext(AES_ECB *cipher) {
    if (!cipher)
        return *((Ciphertext *)0);

    return cipher->state;
}