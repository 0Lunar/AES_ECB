#include "aes_ecb.h"


void InvSubBytes(AES_ECB *cipher) {
    if (!cipher)
        return;
    
    unsigned char *block = cipher->state.block;

    for (uint8_t cell = 0; cell < AES_ECB_BLOCK_SIZE_BYTE; cell++)
        block[cell] = _aes_ecb_rsbox[block[cell]];
}


void InvShiftRows(AES_ECB *cipher) {
    if (!cipher)
        return;

    //Coming soon...
}