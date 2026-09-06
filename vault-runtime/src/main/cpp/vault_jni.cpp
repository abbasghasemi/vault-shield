#include <jni.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#include "vault_crypto.h"

namespace {

static_assert(sizeof(jbyte) == 1, "JNI byte width mismatch");
static_assert(sizeof(jshort) == 2, "JNI short width mismatch");
static_assert(sizeof(jint) == 4, "JNI int width mismatch");
static_assert(sizeof(jlong) == 8, "JNI long width mismatch");
static_assert(sizeof(jfloat) == 4, "JNI float width mismatch");
static_assert(sizeof(jdouble) == 8, "JNI double width mismatch");

constexpr jint kSignalTracer = 1 << 1;
constexpr jint kSignalSuspiciousMap = 1 << 2;

std::vector<uint8_t> copyArray(JNIEnv* env, jbyteArray source) {
    if (source == nullptr) return {};
    jsize size = env->GetArrayLength(source);
    if (size < 0) return {};
    std::vector<uint8_t> result(static_cast<size_t>(size));
    if (size != 0) {
        env->GetByteArrayRegion(
                source, 0, size, reinterpret_cast<jbyte*>(result.data()));
    }
    return result;
}

void throwSecurity(JNIEnv* env, const char* code) {
    jclass type = env->FindClass("java/lang/SecurityException");
    if (type != nullptr) env->ThrowNew(type, code);
}

void wipe(std::vector<uint8_t>& value) {
    vault::secureZero(value.data(), value.size());
}

bool signerMatches(
        const std::vector<uint8_t>& candidates,
        const std::array<uint8_t, 32>& expected) {
    bool matched = false;
    if (candidates.size() % expected.size() == 0) {
        for (size_t offset = 0; offset < candidates.size(); offset += expected.size()) {
            matched |= vault::constantTimeEquals(
                    {candidates.data() + offset, expected.size()},
                    {expected.data(), expected.size()});
        }
    }
    return matched;
}

bool decrypt(
        JNIEnv* env,
        jbyteArray payloadArray,
        jbyteArray shareArray,
        jbyteArray idArray,
        jbyteArray seedCapsuleArray,
        jbyteArray signerCapsuleArray,
        jbyteArray signersArray,
        std::vector<uint8_t>& plaintext) {
    std::vector<uint8_t> payload = copyArray(env, payloadArray);
    std::vector<uint8_t> share = copyArray(env, shareArray);
    std::vector<uint8_t> id = copyArray(env, idArray);
    std::vector<uint8_t> seedCapsule = copyArray(env, seedCapsuleArray);
    std::vector<uint8_t> signerCapsule = copyArray(env, signerCapsuleArray);
    std::vector<uint8_t> signers = copyArray(env, signersArray);
    if (env->ExceptionCheck()) {
        wipe(payload);
        wipe(share);
        wipe(id);
        wipe(seedCapsule);
        wipe(signerCapsule);
        wipe(signers);
        return false;
    }

    std::array<uint8_t, 32> seed{};
    std::array<uint8_t, 32> signer{};
    bool materialOk = vault::unwrapBuildMaterial(
            {share.data(), share.size()},
            {id.data(), id.size()},
            {seedCapsule.data(), seedCapsule.size()},
            {signerCapsule.data(), signerCapsule.size()},
            seed,
            signer);
    if (!materialOk) {
        wipe(payload);
        wipe(share);
        wipe(id);
        wipe(seedCapsule);
        wipe(signerCapsule);
        wipe(signers);
        vault::secureZero(seed.data(), seed.size());
        vault::secureZero(signer.data(), signer.size());
        throwSecurity(env, "E10");
        return false;
    }
    if (!signerMatches(signers, signer)) {
        wipe(payload);
        wipe(share);
        wipe(id);
        wipe(seedCapsule);
        wipe(signerCapsule);
        wipe(signers);
        vault::secureZero(seed.data(), seed.size());
        vault::secureZero(signer.data(), signer.size());
        throwSecurity(env, "E11");
        return false;
    }

    bool ok = vault::decryptPayload(
            {payload.data(), payload.size()},
            {share.data(), share.size()},
            {id.data(), id.size()},
            {seed.data(), seed.size()},
            {signer.data(), signer.size()},
            plaintext);
    vault::secureZero(seed.data(), seed.size());
    vault::secureZero(signer.data(), signer.size());
    wipe(payload);
    wipe(share);
    wipe(id);
    wipe(seedCapsule);
    wipe(signerCapsule);
    wipe(signers);
    if (!ok) {
        throwSecurity(env, "E12");
        return false;
    }
    return true;
}

bool decryptFixed(
        JNIEnv* env,
        jbyteArray payload,
        jbyteArray share,
        jbyteArray id,
        jbyteArray seedCapsule,
        jbyteArray signerCapsule,
        jbyteArray signers,
        size_t expectedSize,
        std::vector<uint8_t>& plaintext) {
    if (!decrypt(
            env, payload, share, id, seedCapsule, signerCapsule, signers, plaintext)) {
        return false;
    }
    if (plaintext.size() == expectedSize) return true;
    wipe(plaintext);
    throwSecurity(env, "E13");
    return false;
}

uint16_t read16le(const uint8_t* p) {
    return static_cast<uint16_t>(p[0])
            | static_cast<uint16_t>(static_cast<uint16_t>(p[1]) << 8u);
}

uint32_t read32le(const uint8_t* p) {
    return static_cast<uint32_t>(p[0])
            | (static_cast<uint32_t>(p[1]) << 8u)
            | (static_cast<uint32_t>(p[2]) << 16u)
            | (static_cast<uint32_t>(p[3]) << 24u);
}

uint64_t read64le(const uint8_t* p) {
    uint64_t result = 0;
    for (size_t i = 0; i < 8; ++i) {
        result |= static_cast<uint64_t>(p[i]) << (i * 8u);
    }
    return result;
}

bool hasTracer() {
    std::ifstream status("/proc/self/status");
    std::string line;
    while (std::getline(status, line)) {
        if (line.rfind("TracerPid:", 0) == 0) {
            size_t first = line.find_first_of("0123456789");
            if (first == std::string::npos) return false;
            return line.find_first_of("123456789", first) != std::string::npos;
        }
    }
    return false;
}

std::string decodeWord(const uint8_t* encoded, size_t size) {
    std::string result(size, '\0');
    for (size_t i = 0; i < size; ++i) {
        result[i] = static_cast<char>(encoded[i] ^ 0x5au);
    }
    return result;
}

bool hasSuspiciousMap() {
    static constexpr uint8_t kWords[][9] = {
            {0x3c, 0x28, 0x33, 0x3e, 0x3b},
            {0x22, 0x2a, 0x35, 0x29, 0x3f, 0x3e},
            {0x29, 0x2f, 0x38, 0x29, 0x2e, 0x28, 0x3b, 0x2e, 0x3f},
            {0x20, 0x23, 0x3d, 0x33, 0x29, 0x31},
            {0x28, 0x33, 0x28, 0x2f},
            {0x36, 0x29, 0x2a, 0x35, 0x29, 0x3f, 0x3e}};
    static constexpr size_t kSizes[] = {5, 6, 9, 6, 4, 7};

    std::ifstream maps("/proc/self/maps");
    std::string line;
    while (std::getline(maps, line)) {
        std::transform(line.begin(), line.end(), line.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        for (size_t i = 0; i < std::size(kSizes); ++i) {
            std::string word = decodeWord(kWords[i], kSizes[i]);
            if (line.find(word) != std::string::npos) return true;
        }
    }
    return false;
}

jbyteArray revealBytes(
        JNIEnv* env,
        jclass,
        jbyteArray payload,
        jbyteArray share,
        jbyteArray id,
        jbyteArray seedCapsule,
        jbyteArray signerCapsule,
        jbyteArray signers) {
    std::vector<uint8_t> plaintext;
    if (!decrypt(
            env, payload, share, id, seedCapsule, signerCapsule, signers, plaintext)) {
        return nullptr;
    }
    jbyteArray output = env->NewByteArray(static_cast<jsize>(plaintext.size()));
    if (output != nullptr && !plaintext.empty()) {
        env->SetByteArrayRegion(
                output, 0, static_cast<jsize>(plaintext.size()),
                reinterpret_cast<const jbyte*>(plaintext.data()));
    }
    wipe(plaintext);
    return output;
}

jbyte revealByte(
        JNIEnv* env, jclass, jbyteArray p, jbyteArray s, jbyteArray i,
        jbyteArray k, jbyteArray e, jbyteArray c) {
    std::vector<uint8_t> plaintext;
    if (!decryptFixed(env, p, s, i, k, e, c, 1, plaintext)) return 0;
    int8_t value = 0;
    std::memcpy(&value, plaintext.data(), sizeof(value));
    wipe(plaintext);
    return static_cast<jbyte>(value);
}

jshort revealShort(
        JNIEnv* env, jclass, jbyteArray p, jbyteArray s, jbyteArray i,
        jbyteArray k, jbyteArray e, jbyteArray c) {
    std::vector<uint8_t> plaintext;
    if (!decryptFixed(env, p, s, i, k, e, c, 2, plaintext)) return 0;
    uint16_t bits = read16le(plaintext.data());
    int16_t value = 0;
    std::memcpy(&value, &bits, sizeof(value));
    wipe(plaintext);
    return static_cast<jshort>(value);
}

jint revealInt(
        JNIEnv* env, jclass, jbyteArray p, jbyteArray s, jbyteArray i,
        jbyteArray k, jbyteArray e, jbyteArray c) {
    std::vector<uint8_t> plaintext;
    if (!decryptFixed(env, p, s, i, k, e, c, 4, plaintext)) return 0;
    uint32_t bits = read32le(plaintext.data());
    int32_t value = 0;
    std::memcpy(&value, &bits, sizeof(value));
    wipe(plaintext);
    return static_cast<jint>(value);
}

jlong revealLong(
        JNIEnv* env, jclass, jbyteArray p, jbyteArray s, jbyteArray i,
        jbyteArray k, jbyteArray e, jbyteArray c) {
    std::vector<uint8_t> plaintext;
    if (!decryptFixed(env, p, s, i, k, e, c, 8, plaintext)) return 0;
    uint64_t bits = read64le(plaintext.data());
    int64_t value = 0;
    std::memcpy(&value, &bits, sizeof(value));
    wipe(plaintext);
    return static_cast<jlong>(value);
}

jfloat revealFloat(
        JNIEnv* env, jclass, jbyteArray p, jbyteArray s, jbyteArray i,
        jbyteArray k, jbyteArray e, jbyteArray c) {
    std::vector<uint8_t> plaintext;
    if (!decryptFixed(env, p, s, i, k, e, c, 4, plaintext)) return 0.0f;
    uint32_t bits = read32le(plaintext.data());
    float value = 0.0f;
    std::memcpy(&value, &bits, sizeof(value));
    wipe(plaintext);
    return static_cast<jfloat>(value);
}

jdouble revealDouble(
        JNIEnv* env, jclass, jbyteArray p, jbyteArray s, jbyteArray i,
        jbyteArray k, jbyteArray e, jbyteArray c) {
    std::vector<uint8_t> plaintext;
    if (!decryptFixed(env, p, s, i, k, e, c, 8, plaintext)) return 0.0;
    uint64_t bits = read64le(plaintext.data());
    double value = 0.0;
    std::memcpy(&value, &bits, sizeof(value));
    wipe(plaintext);
    return static_cast<jdouble>(value);
}

jint signals(JNIEnv*, jclass) {
    jint result = 0;
    if (hasTracer()) result |= kSignalTracer;
    if (hasSuspiciousMap()) result |= kSignalSuspiciousMap;
    return result;
}

}  // namespace

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
    JNIEnv* env = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) {
        return JNI_ERR;
    }
    jclass runtime = env->FindClass("q0/n");
    if (runtime == nullptr) return JNI_ERR;
    JNINativeMethod methods[] = {
            {const_cast<char*>("a"), const_cast<char*>("([B[B[B[B[B[B)[B"),
             reinterpret_cast<void*>(revealBytes)},
            {const_cast<char*>("b"), const_cast<char*>("()I"),
             reinterpret_cast<void*>(signals)},
            {const_cast<char*>("c"), const_cast<char*>("([B[B[B[B[B[B)B"),
             reinterpret_cast<void*>(revealByte)},
            {const_cast<char*>("d"), const_cast<char*>("([B[B[B[B[B[B)S"),
             reinterpret_cast<void*>(revealShort)},
            {const_cast<char*>("e"), const_cast<char*>("([B[B[B[B[B[B)I"),
             reinterpret_cast<void*>(revealInt)},
            {const_cast<char*>("f"), const_cast<char*>("([B[B[B[B[B[B)J"),
             reinterpret_cast<void*>(revealLong)},
            {const_cast<char*>("g"), const_cast<char*>("([B[B[B[B[B[B)F"),
             reinterpret_cast<void*>(revealFloat)},
            {const_cast<char*>("h"), const_cast<char*>("([B[B[B[B[B[B)D"),
             reinterpret_cast<void*>(revealDouble)}};
    if (env->RegisterNatives(runtime, methods, std::size(methods)) != JNI_OK) {
        env->DeleteLocalRef(runtime);
        return JNI_ERR;
    }
    env->DeleteLocalRef(runtime);
    return JNI_VERSION_1_6;
}
