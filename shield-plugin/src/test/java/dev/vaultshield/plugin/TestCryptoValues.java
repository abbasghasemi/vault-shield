package dev.vaultshield.plugin;

/** Test vectors only; production code contains no fallback VaultShield material. */
final class TestCryptoValues {
    static final String NATIVE_SEED =
            "21c4a33e01c88abc3b3d86be23f95df517c632763767f7cc7efeced4ff71a4aa";
    static final String BUILD_SALT =
            "f9a04c7aab5688b2abef70db76ee6c2919d16dde379f6b20c215b118fdd9743d";
    static final String SIGNER =
            "4c7be948fd943e2723dd50d0af219cc3d826112aa4fe5933f6e2a5677faf2419";
    static final String APPLICATION_ID = "dev.vaultshield.sample";

    private TestCryptoValues() {}

    static CryptoConfig config() {
        return CryptoConfig.create(NATIVE_SEED, BUILD_SALT, SIGNER, APPLICATION_ID);
    }
}
