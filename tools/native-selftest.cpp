#include <array>
#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <iostream>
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

void testJavaCrossVector() {
    std::vector<uint8_t> payload = fromHex(
            "25bec38c08c20bc983ff5c9447060ba4f413f7250110f0852b99f741da9aae92"
            "206129f41ca445a1fd586f9f5676b40220bc641f36aa0132bfb8b85fb1d49c4e"
            "397b069c01fa534a8bae");
    std::vector<uint8_t> share = fromHex(
            "b38a506c2a64d0be9588d39696220e7eb3d48f324956b8e04163225462cdbc2e");
    std::vector<uint8_t> id = fromHex("025d9346181d30d008551650989f82c1");
    std::vector<uint8_t> seed = fromHex(
            "21c4a33e01c88abc3b3d86be23f95df517c632763767f7cc7efeced4ff71a4aa");
    std::vector<uint8_t> signer = fromHex(
            "4c7be948fd943e2723dd50d0af219cc3d826112aa4fe5933f6e2a5677faf2419");
    std::vector<uint8_t> seedCapsule = fromHex(
            "683a856946587f0c07c43d8d0db3eb1481d250f9d87d966b12eb0ab23629c386");
    std::vector<uint8_t> signerCapsule = fromHex(
            "1df59046c9ee6d3441c34592b75504d83706d6e06126c4525132272e68f85201");
    std::vector<uint8_t> expected = fromHex(
            "5253412070696e3a20d8b3d984d8a7d985202f207368613235362f6578616d706c65");

    std::array<uint8_t, 32> unwrappedSeed{};
    std::array<uint8_t, 32> unwrappedSigner{};
    require(vault::unwrapBuildMaterial(
                    {share.data(), share.size()}, {id.data(), id.size()},
                    {seedCapsule.data(), seedCapsule.size()},
                    {signerCapsule.data(), signerCapsule.size()},
                    unwrappedSeed, unwrappedSigner),
            "build material capsule shape");
    require(std::equal(unwrappedSeed.begin(), unwrappedSeed.end(), seed.begin()),
            "seed capsule mismatch");
    require(std::equal(unwrappedSigner.begin(), unwrappedSigner.end(), signer.begin()),
            "signer capsule mismatch");

    std::vector<uint8_t> plaintext;
    bool ok = vault::decryptPayload(
            {payload.data(), payload.size()}, {share.data(), share.size()},
            {id.data(), id.size()}, {seed.data(), seed.size()},
            {signer.data(), signer.size()}, plaintext);
    require(ok && plaintext == expected, "Java-to-native protected payload vector");

    payload[0] ^= 1u;
    plaintext.clear();
    ok = vault::decryptPayload(
            {payload.data(), payload.size()}, {share.data(), share.size()},
            {id.data(), id.size()}, {seed.data(), seed.size()},
            {signer.data(), signer.size()}, plaintext);
    require(!ok, "tampered payload was accepted");

    seedCapsule[0] ^= 1u;
    require(vault::unwrapBuildMaterial(
                    {share.data(), share.size()}, {id.data(), id.size()},
                    {seedCapsule.data(), seedCapsule.size()},
                    {signerCapsule.data(), signerCapsule.size()},
                    unwrappedSeed, unwrappedSigner),
            "capsule shape was rejected after mutation");
    require(unwrappedSeed[0] != seed[0], "capsule mutation did not change seed");

    seedCapsule.pop_back();
    require(!vault::unwrapBuildMaterial(
                    {share.data(), share.size()}, {id.data(), id.size()},
                    {seedCapsule.data(), seedCapsule.size()},
                    {signerCapsule.data(), signerCapsule.size()},
                    unwrappedSeed, unwrappedSigner),
            "malformed capsule length was accepted");
}

}  // namespace

int main() {
    testShaAndHmac();
    testChaCha();
    testJavaCrossVector();
    std::cout << "Native crypto self-test: PASS\n";
    return 0;
}
