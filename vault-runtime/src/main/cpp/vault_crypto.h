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

constexpr size_t kMaxLiteralSize = 8192;
// At most 11 prefix, 12 nonce, 16 tag and 10 suffix bytes.
constexpr size_t kMaxPayloadSize = kMaxLiteralSize + 11 + 12 + 16 + 10;

enum class OpenResult { Ok, InvalidMaterial, WrongIdentity, InvalidPayload };

OpenResult openPayload(
        ByteView payload,
        ByteView share,
        ByteView idHash,
        ByteView seedCapsule,
        ByteView signerCapsule,
        ByteView installedIdentity,
        std::vector<uint8_t>& plaintext);

void secureZero(void* memory, size_t size);

}  // namespace vault
