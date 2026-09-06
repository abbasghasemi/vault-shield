cmake_minimum_required(VERSION 3.22.1)
project(n0 LANGUAGES CXX)

add_library(n0 SHARED
    vault_crypto.cpp
    vault_jni.cpp)

target_compile_features(n0 PRIVATE cxx_std_17)
target_compile_options(n0 PRIVATE
    -O3
    -flto=thin
    -fvisibility=hidden
    -fvisibility-inlines-hidden
    -fstack-protector-strong
    -ffunction-sections
    -fdata-sections
    -fno-exceptions
    -fno-ident
    -fno-rtti
    -Wall
    -Wextra
    -Werror)
target_link_options(n0 PRIVATE
    -flto=thin
    -Wl,--gc-sections
    -Wl,--exclude-libs,ALL
    -Wl,--build-id=none
    -Wl,-z,relro
    -Wl,-z,now)
target_link_options(n0 PRIVATE $<$<CONFIG:Release>:-Wl,-s>)
target_compile_definitions(n0 PRIVATE _FORTIFY_SOURCE=2)
