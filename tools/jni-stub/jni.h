#pragma once

// Minimal JNI surface used only by the offline host syntax test. Android builds
// always compile against the NDK's authoritative jni.h.

#include <cstdint>

using jboolean = uint8_t;
using jbyte = int8_t;
using jshort = int16_t;
using jint = int32_t;
using jlong = int64_t;
using jfloat = float;
using jdouble = double;
using jsize = jint;

struct _jobject;
using jobject = _jobject*;
using jclass = jobject;
using jarray = jobject;
using jbyteArray = jarray;
using jfieldID = void*;
using jmethodID = void*;

struct JNINativeMethod {
    char* name;
    char* signature;
    void* fnPtr;
};

class JNIEnv {
public:
    jsize GetArrayLength(jarray array);
    void GetByteArrayRegion(jbyteArray array, jsize start, jsize length, jbyte* output);
    jclass FindClass(const char* name);
    jfieldID GetStaticFieldID(jclass type, const char* name, const char* descriptor);
    jobject GetStaticObjectField(jclass type, jfieldID field);
    jmethodID GetStaticMethodID(jclass type, const char* name, const char* descriptor);
    jobject CallStaticObjectMethod(jclass type, jmethodID method, ...);
    jint ThrowNew(jclass type, const char* message);
    jboolean ExceptionCheck();
    jbyteArray NewByteArray(jsize length);
    void SetByteArrayRegion(
            jbyteArray array, jsize start, jsize length, const jbyte* input);
    jint RegisterNatives(jclass type, const JNINativeMethod* methods, jint count);
    void DeleteLocalRef(jobject reference);
};

class JavaVM {
public:
    jint GetEnv(void** environment, jint version);
};

#define JNIEXPORT __attribute__((visibility("default")))
#define JNICALL
#define JNI_OK 0
#define JNI_ERR (-1)
#define JNI_VERSION_1_6 0x00010006
