#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

#define SHA3_256_RATE 0x88
#define KECCAK_DOMAIN_SEPARATOR 0x01


static const uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};

static const unsigned int R[25] = {0,  1, 62, 28, 27, 36, 44, 6,  55,
                                       20, 3, 10, 43, 25, 39, 41, 45, 15,
                                       21, 8, 18, 2,  61, 56, 14};


static inline uint64_t ROTL64(uint64_t x, unsigned int n) {
  return (x << n) | (x >> (64 - n));
}

static inline uint8_t min_u8(uint8_t a, uint8_t b) {
    return a < b ? a : b;
}

static inline uint8_t max_u8(uint8_t a, uint8_t b) {
    return a > b ? a : b;
}


static inline char* hex_digest_256(uint8_t* data) {

    const char hex_digits[] = "0123456789ABCDEF";

    char* out = malloc(32 * 2 + 1);
    if (!out) return NULL;

    for (size_t i = 0; i < 32; i++) {
        out[i * 2]     = hex_digits[data[i] >> 4];
        out[i * 2 + 1] = hex_digits[data[i] & 0x0F];
    }

    out[32 * 2] = '\0';
    return out;
}

void theta(uint64_t *state) {
  uint64_t C[5], D[5];
  for (int x = 0; x < 5; x++)
    C[x] =
        state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];

  for (int x = 0; x < 5; x++)
    D[x] = C[(x + 4) % 5] ^ ROTL64(C[(x + 1) % 5], 1);

  for (int x = 0; x < 5; x++)
    for (int y = 0; y < 5; y++)
      state[x + 5 * y] ^= D[x];
}


void rho_pi(uint64_t *state) {

  uint64_t B[25];
  for (int x = 0; x < 5; x++) {
    for (int y = 0; y < 5; y++) {
      int idx = x + 5 * y;
      int X = y;
      int Y = (2 * x + 3 * y) % 5;
      B[X + 5 * Y] = ROTL64(state[idx], R[idx]);
    }
  }
  for (int i = 0; i < 25; i++)
    state[i] = B[i];
}

void chi(uint64_t *state) {
  for (int y = 0; y < 5; y++) {
    uint64_t row[5];
    for (int x = 0; x < 5; x++)
      row[x] = state[x + 5 * y];
    for (int x = 0; x < 5; x++)
      state[x + 5 * y] = row[x] ^ ((~row[(x + 1) % 5]) & row[(x + 2) % 5]);
  }
}

void iota(uint64_t *state, int round) { state[0] ^= RC[round]; }

void keccak_f(uint64_t *state) {

  for (int _ = {}; _ < 24; _++) {
    theta(state);
    rho_pi(state);
    chi(state);
    iota(state, _);
  }
}

void absorb_block(uint64_t *state, const uint8_t *block) {
  size_t lanes = SHA3_256_RATE / 8;
  for (size_t j = {}; j < lanes; j++) {
    uint64_t lane = 0;
    for (int k = {}; k < 8; k++) {
      lane |= (uint64_t)(block[j * 8 + k]) << (k * 8);
    }
    state[j] ^= lane;
  }
}

uint8_t* squeeze(uint64_t *state) {
  uint8_t* out = (uint8_t*)malloc(32);
  if(!out) return NULL;

  uint8_t *state_bytes = (uint8_t*)state;

  uint8_t idx = 0;
  while (idx < 32) {
    size_t take = min_u8(SHA3_256_RATE, 32 - idx);
    for (int i=0; i < take;i++) {
        out[idx] = *(state_bytes + i);
        idx++;
    }
    if (idx < 32) {
      keccak_f(state);
    }
  }
  return out;
}


uint8_t* pad(const uint8_t* msg, size_t size) {
    size_t pad_len = SHA3_256_RATE - ((size + 2) % SHA3_256_RATE);
    size_t total = size + pad_len + 2;

    uint8_t* new_msg = malloc(total);
    if (!new_msg) return NULL;

    memcpy(new_msg, msg, size);

    new_msg[size] = KECCAK_DOMAIN_SEPARATOR;

    for (size_t i = size + 1; i < total - 1; i++)
        new_msg[i] = 0x00;

    new_msg[total - 1] = 0x80;
    return new_msg;
}


uint8_t* sha3_256(uint8_t* msg, size_t size) {
  uint64_t state[25] = {0};
  msg = pad(msg, size);
  for (size_t i = {}; i < size; i += SHA3_256_RATE) {
    const uint8_t *block = msg + i;
    absorb_block(state, block);
    keccak_f(state);
  }
  return squeeze(state);
}



int main(int argc, char** argv){

    if(argc < 2)
        return EXIT_FAILURE;

    uint8_t* out = sha3_256((uint8_t*)argv[1], strlen(argv[1]));
    char* digest = hex_digest_256(out);

    printf("%s\n",digest);
    free(out);
    free(digest);

    return EXIT_SUCCESS;

}
