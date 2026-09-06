package dev.vaultshield;

import org.jetbrains.annotations.Nullable;

public interface NativeLoader {
    void loadLibrary(String name);

    static void setProxy(NativeLoader nativeLoader) {
        Proxy.nativeLoader = nativeLoader;
    }

    static NativeLoader proxyHandler() {
        return name -> {
            if (Proxy.nativeLoader == null) {
                System.loadLibrary(name);
            } else {
                Proxy.nativeLoader.loadLibrary(name);
            }
        };
    }

    class Proxy {

        public static @Nullable NativeLoader nativeLoader = null;

    }
}