// Host-only compressed texture regression test, no Windows image or Vulkan device needed.
// c++ -std=c++20 -I<Vulkan-Headers>/include bc_decode_host.cpp ../../driver/gpu/bptc.cpp -o bc_decode_host
#include "../../driver/gpu/bptc.hpp"
#include "../../driver/gpu/formats.hpp"

#include <cassert>
#include <cstdio>
#include <cstring>

using namespace gpu;
int main() {
    uint8_t rgba[16][4]{};
    uint8_t bc1[8]{0x00, 0xf8, 0xe0, 0x07, 0xe4, 0xe4, 0xe4, 0xe4};
    bptc::decode_bc123(bc1, 1, rgba);
    const uint8_t expected[4][4] = {{255,0,0,255},{0,255,0,255},{170,85,0,255},{85,170,0,255}};
    for (int n = 0; n < 16; ++n) assert(!std::memcmp(rgba[n], expected[n % 4], 4));
    uint8_t transparent[8]{0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    bptc::decode_bc123(transparent, 1, rgba);
    for (auto& t : rgba) assert(t[3] == 0);
    uint8_t bc2[16]{0x21,0x43,0x65,0x87,0xa9,0xcb,0xed,0x0f};
    std::memcpy(bc2 + 8, bc1, 8);
    bptc::decode_bc123(bc2, 2, rgba);
    for (int n = 0; n < 16; ++n) assert(rgba[n][3] == ((n + 1) % 16) * 17);
    uint8_t bc3[16]{255, 0};
    std::memcpy(bc3 + 8, bc1, 8);
    bptc::decode_bc123(bc3, 3, rgba);
    for (auto& t : rgba) assert(t[3] == 255);
    uint8_t bc4[8]{0,255,0xff,0xff,0xff,0xff,0xff,0xff}, pixels[32]{};
    bptc::decode_bc4(bc4, false, pixels, 2);
    for (int n = 0; n < 16; ++n) assert(pixels[n * 2] == 255 && pixels[n * 2 + 1] == 0);
    uint8_t snorm[8]{0x80,0x7f,0xb6,0x6d,0xdb,0xb6,0x6d,0xdb}; // all index 6: -127
    bptc::decode_bc4(snorm, true, pixels + 1, 2);
    for (int n = 0; n < 16; ++n) assert(pixels[n * 2] == 255 && pixels[n * 2 + 1] == 0x81);
    for (uint32_t id = 70; id <= 84; ++id) assert(!format_of(id).decode && format_of(id).block == 4);
    g_decode_bc = g_decode_rgtc = true;
    for (uint32_t id = 70; id <= 84; ++id) {
        auto f = format_of(id);
        assert(f.decode == (id - 70) / 3 + 1 && f.block == 4);
        assert(f.bytes == (id <= 72 || (id >= 79 && id <= 81) ? 8 : 16));
    }
    assert(format_of(72).color == VK_FORMAT_R8G8B8A8_SRGB);
    assert(format_of(81).color == VK_FORMAT_R8_SNORM);
    assert(format_of(84).color == VK_FORMAT_R8G8_SNORM);
    std::puts("BC1-5 decode and format mappings: OK");
}
