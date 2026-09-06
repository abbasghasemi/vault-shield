#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace vault {

struct ByteView {
    const uint8_t* data;
    size_t size;
};

std::array<uint8_t, 32> sha256(const std::vector<ByteView>& chunks);

std::array<uint8_t, 32> hmacSha256(
        ByteView key, const std::vector<ByteView>& chunks);

void chacha20Xor(
        const uint8_t key[32],
        const uint8_t nonce[12],
        uint32_t counter,
        ByteView input,
        uint8_t* output);

bool constantTimeEquals(ByteView left, ByteView right);

bool unwrapBuildMaterial(
        ByteView share,
        ByteView idHash,
        ByteView seedCapsule,
        ByteView signerCapsule,
        std::array<uint8_t, 32>& nativeSeed,
        std::array<uint8_t, 32>& signerDigest);

bool decryptPayload(
        ByteView payload,
        ByteView share,
        ByteView idHash,
        ByteView nativeSeed,
        ByteView signerDigest,
        std::vector<uint8_t>& plaintext);

void secureZero(void* memory, size_t size);

}  // namespace vault
