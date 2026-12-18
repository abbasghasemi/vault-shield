#include "vault_crypto.h"

#include <algorithm>
#include <array>
#include <cstring>

namespace vault {
namespace {

constexpr std::array<uint32_t, 64> kSha256K = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
        0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
        0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
        0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
        0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
        0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
        0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
        0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};

inline uint32_t rotateRight(uint32_t value, uint32_t count) {
    return (value >> count) | (value << (32u - count));
}

inline uint32_t rotateLeft(uint32_t value, uint32_t count) {
    return (value << count) | (value >> (32u - count));
}

inline uint32_t read32be(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24u)
            | (static_cast<uint32_t>(p[1]) << 16u)
            | (static_cast<uint32_t>(p[2]) << 8u)
            | static_cast<uint32_t>(p[3]);
}

inline uint32_t read32le(const uint8_t* p) {
    return static_cast<uint32_t>(p[0])
            | (static_cast<uint32_t>(p[1]) << 8u)
            | (static_cast<uint32_t>(p[2]) << 16u)
            | (static_cast<uint32_t>(p[3]) << 24u);
}

inline void write32le(uint32_t value, uint8_t* p) {
    p[0] = static_cast<uint8_t>(value);
    p[1] = static_cast<uint8_t>(value >> 8u);
    p[2] = static_cast<uint8_t>(value >> 16u);
    p[3] = static_cast<uint8_t>(value >> 24u);
}

class Sha256State {
public:
    Sha256State()
            : state_{0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                     0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u} {}

    void update(const uint8_t* bytes, size_t size) {
        if (bytes == nullptr && size != 0) return;
        for (size_t i = 0; i < size; ++i) {
            buffer_[bufferSize_++] = bytes[i];
            if (bufferSize_ == buffer_.size()) {
                transform(buffer_.data());
                totalBytes_ += 64;
                bufferSize_ = 0;
            }
        }
    }

    std::array<uint8_t, 32> finish() {
        uint64_t totalBits = (totalBytes_ + bufferSize_) * 8u;
        buffer_[bufferSize_++] = 0x80u;
        if (bufferSize_ > 56) {
            std::fill(buffer_.begin() + static_cast<ptrdiff_t>(bufferSize_),
                      buffer_.end(), 0);
            transform(buffer_.data());
            bufferSize_ = 0;
        }
        std::fill(buffer_.begin() + static_cast<ptrdiff_t>(bufferSize_),
                  buffer_.begin() + 56, 0);
        for (int i = 0; i < 8; ++i) {
            buffer_[63 - i] = static_cast<uint8_t>(totalBits >> (i * 8));
        }
        transform(buffer_.data());

        std::array<uint8_t, 32> result{};
        for (size_t i = 0; i < state_.size(); ++i) {
            result[i * 4] = static_cast<uint8_t>(state_[i] >> 24u);
            result[i * 4 + 1] = static_cast<uint8_t>(state_[i] >> 16u);
            result[i * 4 + 2] = static_cast<uint8_t>(state_[i] >> 8u);
            result[i * 4 + 3] = static_cast<uint8_t>(state_[i]);
        }
        secureZero(buffer_.data(), buffer_.size());
        secureZero(state_.data(), state_.size() * sizeof(uint32_t));
        return result;
    }

private:
    void transform(const uint8_t block[64]) {
        uint32_t w[64]{};
        for (int i = 0; i < 16; ++i) w[i] = read32be(block + i * 4);
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotateRight(w[i - 15], 7)
                    ^ rotateRight(w[i - 15], 18) ^ (w[i - 15] >> 3u);
            uint32_t s1 = rotateRight(w[i - 2], 17)
                    ^ rotateRight(w[i - 2], 19) ^ (w[i - 2] >> 10u);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint32_t a = state_[0], b = state_[1], c = state_[2], d = state_[3];
        uint32_t e = state_[4], f = state_[5], g = state_[6], h = state_[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t s1 = rotateRight(e, 6) ^ rotateRight(e, 11) ^ rotateRight(e, 25);
            uint32_t choose = (e & f) ^ (~e & g);
            uint32_t temp1 = h + s1 + choose + kSha256K[i] + w[i];
            uint32_t s0 = rotateRight(a, 2) ^ rotateRight(a, 13) ^ rotateRight(a, 22);
            uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
            uint32_t temp2 = s0 + majority;
            h = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }
        state_[0] += a; state_[1] += b; state_[2] += c; state_[3] += d;
        state_[4] += e; state_[5] += f; state_[6] += g; state_[7] += h;
        secureZero(w, sizeof(w));
    }

    std::array<uint32_t, 8> state_;
    std::array<uint8_t, 64> buffer_{};
    size_t bufferSize_ = 0;
    uint64_t totalBytes_ = 0;
};

inline void quarterRound(uint32_t* x, int a, int b, int c, int d) {
    x[a] += x[b]; x[d] = rotateLeft(x[d] ^ x[a], 16);
    x[c] += x[d]; x[b] = rotateLeft(x[b] ^ x[c], 12);
    x[a] += x[b]; x[d] = rotateLeft(x[d] ^ x[a], 8);
    x[c] += x[d]; x[b] = rotateLeft(x[b] ^ x[c], 7);
}

std::array<uint8_t, 4> littleEndian(uint32_t value) {
    return {static_cast<uint8_t>(value), static_cast<uint8_t>(value >> 8u),
            static_cast<uint8_t>(value >> 16u), static_cast<uint8_t>(value >> 24u)};
}

}  // namespace

void secureZero(void* memory, size_t size) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(memory);
    while (size-- != 0) *p++ = 0;
}

std::array<uint8_t, 32> sha256(const std::vector<ByteView>& chunks) {
    Sha256State state;
    for (const ByteView& chunk : chunks) state.update(chunk.data, chunk.size);
    return state.finish();
}

std::array<uint8_t, 32> hmacSha256(
        ByteView key, const std::vector<ByteView>& chunks) {
    std::array<uint8_t, 64> keyBlock{};
    if (key.size > keyBlock.size()) {
        auto hashed = sha256({key});
        std::copy(hashed.begin(), hashed.end(), keyBlock.begin());
        secureZero(hashed.data(), hashed.size());
    } else if (key.size != 0) {
        std::copy(key.data, key.data + key.size, keyBlock.begin());
    }
    std::array<uint8_t, 64> innerPad{};
    std::array<uint8_t, 64> outerPad{};
    for (size_t i = 0; i < keyBlock.size(); ++i) {
        innerPad[i] = static_cast<uint8_t>(keyBlock[i] ^ 0x36u);
        outerPad[i] = static_cast<uint8_t>(keyBlock[i] ^ 0x5cu);
    }

    std::vector<ByteView> innerChunks;
    innerChunks.reserve(chunks.size() + 1);
    innerChunks.push_back({innerPad.data(), innerPad.size()});
    innerChunks.insert(innerChunks.end(), chunks.begin(), chunks.end());
    auto inner = sha256(innerChunks);
    auto result = sha256({{outerPad.data(), outerPad.size()},
                          {inner.data(), inner.size()}});
    secureZero(keyBlock.data(), keyBlock.size());
    secureZero(innerPad.data(), innerPad.size());
    secureZero(outerPad.data(), outerPad.size());
    secureZero(inner.data(), inner.size());
    return result;
}

void chacha20Xor(
        const uint8_t key[32],
        const uint8_t nonce[12],
        uint32_t counter,
        ByteView input,
        uint8_t* output) {
    uint32_t state[16] = {0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u};
    for (int i = 0; i < 8; ++i) state[4 + i] = read32le(key + i * 4);
    state[12] = counter;
    state[13] = read32le(nonce);
    state[14] = read32le(nonce + 4);
    state[15] = read32le(nonce + 8);

    std::array<uint8_t, 64> stream{};
    for (size_t offset = 0; offset < input.size; offset += stream.size()) {
        uint32_t working[16];
        std::copy(state, state + 16, working);
        for (int round = 0; round < 10; ++round) {
            quarterRound(working, 0, 4, 8, 12);
            quarterRound(working, 1, 5, 9, 13);
            quarterRound(working, 2, 6, 10, 14);
            quarterRound(working, 3, 7, 11, 15);
            quarterRound(working, 0, 5, 10, 15);
            quarterRound(working, 1, 6, 11, 12);
            quarterRound(working, 2, 7, 8, 13);
            quarterRound(working, 3, 4, 9, 14);
        }
        for (int i = 0; i < 16; ++i) write32le(working[i] + state[i], stream.data() + i * 4);
        size_t count = std::min(stream.size(), input.size - offset);
        for (size_t i = 0; i < count; ++i) {
            output[offset + i] = static_cast<uint8_t>(input.data[offset + i] ^ stream[i]);
        }
        ++state[12];
        secureZero(working, sizeof(working));
    }
    secureZero(state, sizeof(state));
    secureZero(stream.data(), stream.size());
}

bool constantTimeEquals(ByteView left, ByteView right) {
    if (left.size != right.size) return false;
    uint8_t difference = 0;
    for (size_t i = 0; i < left.size; ++i) difference |= left.data[i] ^ right.data[i];
    return difference == 0;
}

namespace {

bool matchesIdentity(ByteView share, ByteView idHash, ByteView capsule, ByteView identity) {
    if (capsule.size == 32) {
        // Providers generated by the v1 plugin carry a masked certificate digest.
        constexpr uint8_t label[] = "signer-capsule-v1";
        auto expected = sha256({share, idHash, {label, sizeof(label) - 1}});
        for (size_t i = 0; i < expected.size(); ++i) expected[i] ^= identity.data[i];
        return constantTimeEquals(capsule, {expected.data(), expected.size()});
    }
    constexpr uint8_t label[] = "signer-capsule-v2";
    auto expected = sha256({{label, sizeof(label) - 1}, share, idHash, identity});
    return constantTimeEquals({capsule.data + 1, capsule.size - 1},
                              {expected.data(), expected.size()});
}

bool decryptPayload(
        ByteView payload,
        ByteView share,
        ByteView idHash,
        ByteView nativeSeed,
        ByteView installedIdentity,
        std::vector<uint8_t>& plaintext) {
    constexpr uint8_t kWireLabel[] = {'w', 'i', 'r', 'e', '-', 'v', '1'};
    size_t prefix = 4u + (share.data[0] & 0x07u);
    size_t suffix = 3u + (share.data[1] & 0x07u);
    constexpr size_t kNonceSize = 12;
    constexpr size_t kTagSize = 16;
    size_t overhead = prefix + kNonceSize + kTagSize + suffix;
    if (payload.size < overhead || payload.size > overhead + kMaxLiteralSize) return false;

    std::vector<uint8_t> raw(payload.size);
    size_t offset = 0;
    uint32_t block = 0;
    while (offset < payload.size) {
        auto counter = littleEndian(block++);
        auto mask = sha256({share, idHash, {counter.data(), counter.size()},
                            {kWireLabel, sizeof(kWireLabel)}});
        size_t count = std::min(mask.size(), payload.size - offset);
        for (size_t i = 0; i < count; ++i) raw[offset + i] = payload.data[offset + i] ^ mask[i];
        secureZero(mask.data(), mask.size());
        offset += count;
    }

    const uint8_t* nonce = raw.data() + prefix;
    const uint8_t* tag = nonce + kNonceSize;
    const uint8_t* cipher = tag + kTagSize;
    size_t cipherSize = raw.size() - overhead;

    auto key = sha256({nativeSeed, share, {nonce, kNonceSize}, installedIdentity, idHash});
    auto expectedTag = hmacSha256(
            {key.data(), key.size()},
            {{nonce, kNonceSize}, {cipher, cipherSize}, idHash,
             {raw.data(), prefix}, {raw.data() + raw.size() - suffix, suffix}});
    bool authentic = constantTimeEquals({tag, kTagSize}, {expectedTag.data(), kTagSize});
    if (!authentic) {
        secureZero(key.data(), key.size());
        secureZero(expectedTag.data(), expectedTag.size());
        secureZero(raw.data(), raw.size());
        return false;
    }

    plaintext.resize(cipherSize);
    chacha20Xor(key.data(), nonce, 1, {cipher, cipherSize}, plaintext.data());
    secureZero(key.data(), key.size());
    secureZero(expectedTag.data(), expectedTag.size());
    secureZero(raw.data(), raw.size());
    return true;
}

}  // namespace

OpenResult openPayload(
        ByteView payload,
        ByteView share,
        ByteView idHash,
        ByteView seedCapsule,
        ByteView signerCapsule,
        ByteView installedIdentity,
        std::vector<uint8_t>& plaintext) {
    secureZero(plaintext.data(), plaintext.size());
    plaintext.clear();
    bool legacy = signerCapsule.size == 32;
    bool v2 = signerCapsule.size == 33 && signerCapsule.data[0] == 2;
    if (share.size != 32 || idHash.size != 16 || seedCapsule.size != 32 || (!legacy && !v2)) {
        return OpenResult::InvalidMaterial;
    }
    if (installedIdentity.size != 32
            || !matchesIdentity(share, idHash, signerCapsule, installedIdentity)) {
        return OpenResult::WrongIdentity;
    }

    constexpr uint8_t label[] = "seed-capsule-v1";
    auto seed = sha256({share, idHash, {label, sizeof(label) - 1}});
    for (size_t i = 0; i < seed.size(); ++i) seed[i] ^= seedCapsule.data[i];
    bool ok = decryptPayload(payload, share, idHash, {seed.data(), seed.size()},
                             installedIdentity, plaintext);
    secureZero(seed.data(), seed.size());
    return ok ? OpenResult::Ok : OpenResult::InvalidPayload;
}

}  // namespace vault
