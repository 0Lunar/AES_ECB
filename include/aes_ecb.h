#ifndef __AES_ECB_H__
#define __AES_ECB_H__

#define AES_ECB_KEY_SIZE 128
#define AES_ECB_KEY_SIZE_BYTE 16
#define AES_ECB_BLOCK_SIZE 128
#define AES_ECB_BLOCK_SIZE_BYTE 16
#define AES_ECB_KEY_ROUNDS 11


#include <stdint.h>


extern const unsigned char _aes_ecb_sbox[256];
extern const unsigned char _aes_ecb_rsbox[256];


typedef struct _ciphertext {
    unsigned char block[AES_ECB_BLOCK_SIZE_BYTE];
} Ciphertext;


typedef struct _aes_ecb {
    unsigned char roundKey[AES_ECB_KEY_ROUNDS][AES_ECB_KEY_SIZE_BYTE];
    Ciphertext state;
} AES_ECB;


AES_ECB *InitAES(const unsigned char key[AES_ECB_KEY_SIZE_BYTE]);
void FreeAES(AES_ECB *cipher);
void KeyExpansion(AES_ECB *cipher);
void AddRoundKey(AES_ECB *cipher, uint8_t round);
void SubBytes(AES_ECB *cipher);
void InvSubBytes(AES_ECB *cipher);
void ShiftRows(AES_ECB *cipher);
void InvShiftRows(AES_ECB *cipher);
void MixColumns(AES_ECB *cipher);
void InvMixColumns(AES_ECB *cipher);
unsigned char gmul(unsigned char a, unsigned char b);
void AES_Encrypt(AES_ECB *cipher, const unsigned char *msg);
void AES_Decrypt(AES_ECB *cipher, const unsigned char *msg);
Ciphertext AES_Ciphertext(AES_ECB *cipher);


#endif