// BC1 through BC7 blocks to texels, for GPUs without them.
#pragma once
#include <cstdint>

namespace bptc {
void decode_bc7(const uint8_t block[16], uint8_t out[16][4]);
void decode_bc6h(const uint8_t block[16], bool is_signed, uint16_t out[16][4]);  // half floats
void decode_bc123(const uint8_t* block, int which, uint8_t out[16][4]);
void decode_bc4(const uint8_t block[8], bool is_signed, uint8_t* out, int step);
}
