#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

#include "vault_crypto.h"

namespace {

std::vector<uint8_t> fromHex(const std::string& hex) {
    if (hex.size() % 2 != 0) throw std::runtime_error("odd hex length");
    std::vector<uint8_t> value(hex.size() / 2);
    for (size_t i = 0; i < value.size(); ++i) {
        value[i] = static_cast<uint8_t>(
                std::stoul(hex.substr(i * 2, 2), nullptr, 16));
    }
    return value;
}

std::string toHex(const uint8_t* bytes, size_t size) {
    static constexpr char alphabet[] = "0123456789abcdef";
    std::string result(size * 2, '0');
    for (size_t i = 0; i < size; ++i) {
        result[i * 2] = alphabet[bytes[i] >> 4u];
        result[i * 2 + 1] = alphabet[bytes[i] & 0x0fu];
    }
    return result;
}

void require(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "Native crypto self-test failed: " << message << '\n';
        std::exit(1);
    }
}

void testShaAndHmac() {
    const std::string abc = "abc";
    auto hash = vault::sha256({{reinterpret_cast<const uint8_t*>(abc.data()), abc.size()}});
    require(toHex(hash.data(), hash.size()) ==
                    "ba7816bf8f01cfea414140de5dae2223"
                    "b00361a396177a9cb410ff61f20015ad",
            "SHA-256 vector");

    const std::string key = "key";
    const std::string message = "The quick brown fox jumps over the lazy dog";
    auto mac = vault::hmacSha256(
            {reinterpret_cast<const uint8_t*>(key.data()), key.size()},
            {{reinterpret_cast<const uint8_t*>(message.data()), message.size()}});
    require(toHex(mac.data(), mac.size()) ==
                    "f7bc83f430538424b13298e6aa6fb143"
                    "ef4d59a14946175997479dbc2d1a3cd8",
            "HMAC-SHA256 vector");
}

void testChaCha() {
    std::array<uint8_t, 32> key{};
    for (size_t i = 0; i < key.size(); ++i) key[i] = static_cast<uint8_t>(i);
    std::vector<uint8_t> nonce = fromHex("000000090000004a00000000");
    std::array<uint8_t, 64> input{};
    std::array<uint8_t, 64> output{};
    vault::chacha20Xor(
            key.data(), nonce.data(), 1,
            {input.data(), input.size()}, output.data());
    require(toHex(output.data(), output.size()) ==
                    "10f1e7e4d13b5915500fdd1fa32071c4"
                    "c7d1f4c733c068030422aa9ac3d46c4e"
                    "d2826446079faa0914c2d705d98b02a2"
                    "b5129cd1de164eb9cbd083e8a2503c4e",
            "RFC 8439 ChaCha20 vector");
}

vault::ByteView view(const std::vector<uint8_t>& bytes) {
    return {bytes.data(), bytes.size()};
}

struct ProtectedValue {
    std::vector<uint8_t> payload;
    std::vector<uint8_t> share;
    std::vector<uint8_t> id;
    std::vector<uint8_t> seedCapsule;
    std::vector<uint8_t> signerCapsule;
    std::vector<uint8_t> identity;

    void check(vault::OpenResult expected, const char* message) const {
        // Reuse a non-empty output buffer to catch stale plaintext on any error path.
        std::vector<uint8_t> plaintext(64, 0xab);
        auto result = vault::openPayload(
                view(payload), view(share), view(id), view(seedCapsule), view(signerCapsule),
                view(identity), plaintext);
        require(result == expected, message);
        if (result == vault::OpenResult::Ok) {
            require(plaintext == fromHex(
                    "5253412070696e3a20d8b3d984d8a7d985202f207368613235362f6578616d706c65"),
                    "Java-to-native plaintext mismatch");
        } else {
            require(plaintext.empty(), "failed open left plaintext behind");
        }
    }
};

void testLegacyVector() {
    using vault::OpenResult;
    ProtectedValue legacy{
            fromHex("25bec38c08c20bc983ff5c9447060ba4f413f7250110f0852b99f741da9aae92"
                    "206129f41ca445a1fd586f9f5676b40220bc641f36aa0132bfb8b85fb1d49c4e"
                    "397b069c01fa534a8bae"),
            fromHex("b38a506c2a64d0be9588d39696220e7eb3d48f324956b8e04163225462cdbc2e"),
            fromHex("025d9346181d30d008551650989f82c1"),
            fromHex("683a856946587f0c07c43d8d0db3eb1481d250f9d87d966b12eb0ab23629c386"),
            fromHex("1df59046c9ee6d3441c34592b75504d83706d6e06126c4525132272e68f85201"),
            fromHex("ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100")};
    legacy.check(OpenResult::Ok, "legacy payload rejected");
    legacy.identity.resize(64);
    legacy.check(OpenResult::WrongIdentity, "legacy payload accepted additional signer");
    legacy.identity.resize(32);
    legacy.identity[0] ^= 1u;
    legacy.check(OpenResult::WrongIdentity, "legacy payload accepted wrong signer");
}

void testJavaCrossVector() {
    using vault::OpenResult;
    // Produced by CryptoSelfTest for dev.vaultshield.sample.
    const ProtectedValue original{
            fromHex("8c2d7a7df5c61263e63ba92e87dfd141128b4f92c9771f0e24ffd5fb9eb72931"
                    "e59c33e941dea4ab45f44a1ecc9a11149cb6ecf4fab8d0ea2bc01067d43f86e4"
                    "3c86dc2cd361da6d9b946a9af0d5146ba5c463"),
            fromHex("ff4f496e1458cd745a43ca6c1944091265415c3ce0da33ecc9b00dc32996022a"),
            fromHex("025d9346181d30d008551650989f82c1"),
            fromHex("38eb53d26381591639a82d21a393be055d9aedf817e6cad3cd9eafe39c89a53a"),
            fromHex("02494682ec4a3cfc14cc0e1dad45e4b110026040a8857a8dbaa5877ec5f00108d9"),
            fromHex("c0576f331838d15da42b12b3608d678eae45167ba27cf9c1edbde57a5e94a139")};
    original.check(OpenResult::Ok, "Java v2 payload rejected");

    auto changed = original;
    changed.identity[0] ^= 1u;
    changed.check(OpenResult::WrongIdentity, "wrong application identity accepted");

    // Even a valid commitment to another identity must fail payload authentication.
    constexpr uint8_t label[] = "signer-capsule-v2";
    auto commitment = vault::sha256({{label, sizeof(label) - 1}, view(changed.share),
                                     view(changed.id), view(changed.identity)});
    std::copy(commitment.begin(), commitment.end(), changed.signerCapsule.begin() + 1);
    changed.check(OpenResult::InvalidPayload, "key derivation ignored installed identity");

    changed = original;
    changed.identity.resize(64);
    changed.check(OpenResult::WrongIdentity, "additional digest accepted");
    changed.identity.clear();
    changed.check(OpenResult::WrongIdentity, "empty identity accepted");

    changed = original;
    changed.signerCapsule[0] = 3;
    changed.check(OpenResult::InvalidMaterial, "unknown capsule version accepted");
    changed.signerCapsule.resize(31);
    changed.check(OpenResult::InvalidMaterial, "short signer capsule accepted");
    changed.signerCapsule.resize(34);
    changed.check(OpenResult::InvalidMaterial, "long signer capsule accepted");

    changed = original;
    changed.signerCapsule.back() ^= 1u;
    changed.check(OpenResult::WrongIdentity, "damaged identity commitment accepted");
    changed = original;
    changed.signerCapsule.pop_back();
    changed.check(OpenResult::WrongIdentity, "truncated v2 capsule accepted as v1");

    changed = original;
    changed.seedCapsule[0] ^= 1u;
    changed.check(OpenResult::InvalidPayload, "tampered seed accepted");
    changed.seedCapsule.pop_back();
    changed.check(OpenResult::InvalidMaterial, "short seed capsule accepted");

    for (size_t i = 0; i < original.payload.size(); ++i) {
        changed = original;
        changed.payload[i] ^= 1u;
        changed.check(OpenResult::InvalidPayload, "tampered payload accepted");
        changed.payload.resize(i);
        changed.check(OpenResult::InvalidPayload, "truncated payload accepted");
    }
    changed.payload.resize(vault::kMaxPayloadSize + 1);
    changed.check(OpenResult::InvalidPayload, "oversized payload accepted");
}

}  // namespace

int main() {
    testShaAndHmac();
    testChaCha();
    testLegacyVector();
    testJavaCrossVector();
    std::cout << "Native crypto self-test: PASS\n";
    return 0;
}
