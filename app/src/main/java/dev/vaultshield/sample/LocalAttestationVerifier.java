package dev.vaultshield.sample;

import android.util.Base64;

import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Enumerated;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.ASN1TaggedObject;

import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
public final class LocalAttestationVerifier {

    /*
     * Android Key Attestation extension:
     *
     * 1.3.6.1.4.1.11129.2.1.17
     */
    private static final String KEY_ATTESTATION_OID =
            "1.3.6.1.4.1.11129.2.1.17";

    /*
     * SecurityLevel enum
     */
    public enum SecurityLevel {
        SOFTWARE(0),
        TRUSTED_ENVIRONMENT(1),
        STRONGBOX(2),
        UNKNOWN(-1);

        private final int value;

        SecurityLevel(int value) {
            this.value = value;
        }

        public static SecurityLevel fromInt(int value) {
            for (SecurityLevel level : values()) {
                if (level.value == value) {
                    return level;
                }
            }

            return UNKNOWN;
        }
    }

    /*
     * VerifiedBootState enum
     */
    public enum VerifiedBootState {
        VERIFIED(0),
        SELF_SIGNED(1),
        UNVERIFIED(2),
        FAILED(3),
        UNKNOWN(-1);

        private final int value;

        VerifiedBootState(int value) {
            this.value = value;
        }

        public static VerifiedBootState fromInt(int value) {
            for (VerifiedBootState state : values()) {
                if (state.value == value) {
                    return state;
                }
            }

            return UNKNOWN;
        }
    }

    /*
     * Key origin
     */
    public enum KeyOrigin {
        GENERATED(0),
        DERIVED(1),
        IMPORTED(2),
        UNKNOWN(999);

        private final int value;

        KeyOrigin(int value) {
            this.value = value;
        }

        public static KeyOrigin fromInt(int value) {
            for (KeyOrigin origin : values()) {
                if (origin.value == value) {
                    return origin;
                }
            }

            return UNKNOWN;
        }
    }

    public static final class PackageInfo {

        private final String packageName;
        private final long version;

        public PackageInfo(
                String packageName,
                long version
        ) {
            this.packageName = packageName;
            this.version = version;
        }

        public String getPackageName() {
            return packageName;
        }

        public long getVersion() {
            return version;
        }
    }

    public static final class RootOfTrust {

        private final byte[] verifiedBootKey;
        private final boolean deviceLocked;
        private final VerifiedBootState verifiedBootState;
        private final byte[] verifiedBootHash;

        public RootOfTrust(
                byte[] verifiedBootKey,
                boolean deviceLocked,
                VerifiedBootState verifiedBootState,
                byte[] verifiedBootHash
        ) {
            this.verifiedBootKey = cloneBytes(verifiedBootKey);
            this.deviceLocked = deviceLocked;
            this.verifiedBootState = verifiedBootState;
            this.verifiedBootHash = cloneBytes(verifiedBootHash);
        }

        public byte[] getVerifiedBootKey() {
            return cloneBytes(verifiedBootKey);
        }

        public boolean isDeviceLocked() {
            return deviceLocked;
        }

        public VerifiedBootState getVerifiedBootState() {
            return verifiedBootState;
        }

        public byte[] getVerifiedBootHash() {
            return cloneBytes(verifiedBootHash);
        }
    }

    public static final class AttestationApplicationId {

        private final List<PackageInfo> packages;
        private final List<byte[]> signatureDigests;

        public AttestationApplicationId(
                List<PackageInfo> packages,
                List<byte[]> signatureDigests
        ) {
            this.packages =
                    Collections.unmodifiableList(
                            new ArrayList<>(packages)
                    );

            List<byte[]> digests = new ArrayList<>();

            for (byte[] digest : signatureDigests) {
                digests.add(cloneBytes(digest));
            }

            this.signatureDigests =
                    Collections.unmodifiableList(digests);
        }

        public List<PackageInfo> getPackages() {
            return packages;
        }

        public List<byte[]> getSignatureDigests() {
            List<byte[]> result = new ArrayList<>();

            for (byte[] digest : signatureDigests) {
                result.add(cloneBytes(digest));
            }

            return result;
        }
    }

    public static final class Result {

        private final boolean validExtension;

        private final int attestationVersion;
        private final SecurityLevel attestationSecurityLevel;

        private final int keyMintVersion;
        private final SecurityLevel keyMintSecurityLevel;

        private final byte[] attestationChallenge;
        private final byte[] uniqueId;

        private final RootOfTrust rootOfTrust;

        private final Integer algorithm;
        private final Integer keySize;
        private final Integer ecCurve;

        private final List<Integer> purposes;
        private final List<Integer> digests;
        private final List<Integer> paddings;

        private final KeyOrigin origin;

        private final Boolean userAuthenticationRequired;
        private final Long authTimeout;

        private final Boolean unlockedDeviceRequired;
        private final Boolean trustedUserPresenceRequired;
        private final Boolean trustedConfirmationRequired;

        private final Integer osVersion;
        private final Integer osPatchLevel;
        private final Integer vendorPatchLevel;
        private final Integer bootPatchLevel;

        private final String brand;
        private final String device;
        private final String manufacturer;
        private final String model;
        private final String product;
        private final String serial;

        private final AttestationApplicationId applicationId;

        private final Map<Integer, byte[]> rawHardwareTags;
        private final Map<Integer, byte[]> rawSoftwareTags;

        public Result(
                boolean validExtension,
                int attestationVersion,
                SecurityLevel attestationSecurityLevel,
                int keyMintVersion,
                SecurityLevel keyMintSecurityLevel,
                byte[] attestationChallenge,
                byte[] uniqueId,
                RootOfTrust rootOfTrust,
                Integer algorithm,
                Integer keySize,
                Integer ecCurve,
                List<Integer> purposes,
                List<Integer> digests,
                List<Integer> paddings,
                KeyOrigin origin,
                Boolean userAuthenticationRequired,
                Long authTimeout,
                Boolean unlockedDeviceRequired,
                Boolean trustedUserPresenceRequired,
                Boolean trustedConfirmationRequired,
                Integer osVersion,
                Integer osPatchLevel,
                Integer vendorPatchLevel,
                Integer bootPatchLevel,
                String brand,
                String device,
                String manufacturer,
                String model,
                String product,
                String serial,
                AttestationApplicationId applicationId,
                Map<Integer, byte[]> rawHardwareTags,
                Map<Integer, byte[]> rawSoftwareTags
        ) {
            this.validExtension = validExtension;
            this.attestationVersion = attestationVersion;
            this.attestationSecurityLevel =
                    attestationSecurityLevel;
            this.keyMintVersion = keyMintVersion;
            this.keyMintSecurityLevel =
                    keyMintSecurityLevel;
            this.attestationChallenge =
                    cloneBytes(attestationChallenge);
            this.uniqueId =
                    cloneBytes(uniqueId);
            this.rootOfTrust = rootOfTrust;
            this.algorithm = algorithm;
            this.keySize = keySize;
            this.ecCurve = ecCurve;
            this.purposes =
                    Collections.unmodifiableList(
                            new ArrayList<>(purposes)
                    );
            this.digests =
                    Collections.unmodifiableList(
                            new ArrayList<>(digests)
                    );
            this.paddings =
                    Collections.unmodifiableList(
                            new ArrayList<>(paddings)
                    );
            this.origin = origin;
            this.userAuthenticationRequired =
                    userAuthenticationRequired;
            this.authTimeout = authTimeout;
            this.unlockedDeviceRequired =
                    unlockedDeviceRequired;
            this.trustedUserPresenceRequired =
                    trustedUserPresenceRequired;
            this.trustedConfirmationRequired =
                    trustedConfirmationRequired;
            this.osVersion = osVersion;
            this.osPatchLevel = osPatchLevel;
            this.vendorPatchLevel =
                    vendorPatchLevel;
            this.bootPatchLevel =
                    bootPatchLevel;
            this.brand = brand;
            this.device = device;
            this.manufacturer = manufacturer;
            this.model = model;
            this.product = product;
            this.serial = serial;
            this.applicationId = applicationId;
            this.rawHardwareTags = rawHardwareTags;
            this.rawSoftwareTags = rawSoftwareTags;
        }

        public boolean isValidExtension() {
            return validExtension;
        }

        public int getAttestationVersion() {
            return attestationVersion;
        }

        public SecurityLevel getAttestationSecurityLevel() {
            return attestationSecurityLevel;
        }

        public int getKeyMintVersion() {
            return keyMintVersion;
        }

        public SecurityLevel getKeyMintSecurityLevel() {
            return keyMintSecurityLevel;
        }

        public byte[] getAttestationChallenge() {
            return cloneBytes(attestationChallenge);
        }

        public byte[] getUniqueId() {
            return cloneBytes(uniqueId);
        }

        public RootOfTrust getRootOfTrust() {
            return rootOfTrust;
        }

        public Integer getAlgorithm() {
            return algorithm;
        }

        public Integer getKeySize() {
            return keySize;
        }

        public Integer getEcCurve() {
            return ecCurve;
        }

        public List<Integer> getPurposes() {
            return purposes;
        }

        public List<Integer> getDigests() {
            return digests;
        }

        public List<Integer> getPaddings() {
            return paddings;
        }

        public KeyOrigin getOrigin() {
            return origin;
        }

        public Boolean getUserAuthenticationRequired() {
            return userAuthenticationRequired;
        }

        public Long getAuthTimeout() {
            return authTimeout;
        }

        public Boolean getUnlockedDeviceRequired() {
            return unlockedDeviceRequired;
        }

        public Boolean getTrustedUserPresenceRequired() {
            return trustedUserPresenceRequired;
        }

        public Boolean getTrustedConfirmationRequired() {
            return trustedConfirmationRequired;
        }

        public Integer getOsVersion() {
            return osVersion;
        }

        public Integer getOsPatchLevel() {
            return osPatchLevel;
        }

        public Integer getVendorPatchLevel() {
            return vendorPatchLevel;
        }

        public Integer getBootPatchLevel() {
            return bootPatchLevel;
        }

        public String getBrand() {
            return brand;
        }

        public String getDevice() {
            return device;
        }

        public String getManufacturer() {
            return manufacturer;
        }

        public String getModel() {
            return model;
        }

        public String getProduct() {
            return product;
        }

        public String getSerial() {
            return serial;
        }

        public AttestationApplicationId getApplicationId() {
            return applicationId;
        }

        public Map<Integer, byte[]> getRawHardwareTags() {
            return rawHardwareTags;
        }

        public Map<Integer, byte[]> getRawSoftwareTags() {
            return rawSoftwareTags;
        }
    }

    public static Result parse(
            X509Certificate certificate
    ) {
        if (certificate == null) {
            throw new IllegalArgumentException(
                    "certificate == null"
            );
        }

        try {
            byte[] extensionValue =
                    certificate.getExtensionValue(
                            KEY_ATTESTATION_OID
                    );

            if (extensionValue == null) {
                throw new IllegalStateException(
                        "Android Key Attestation extension not found"
                );
            }

            /*
             * X509 extension:
             *
             * OCTET STRING -> DER encoded KeyDescription
             */
            ASN1Primitive outer =
                    ASN1Primitive.fromByteArray(
                            extensionValue
                    );

            ASN1OctetString outerOctet =
                    ASN1OctetString.getInstance(outer);

            ASN1Primitive inner =
                    ASN1Primitive.fromByteArray(
                            outerOctet.getOctets()
                    );

            ASN1Sequence keyDescription =
                    ASN1Sequence.getInstance(inner);

            if (keyDescription.size() < 8) {
                throw new IllegalStateException(
                        "Invalid KeyDescription"
                );
            }

            int index = 0;

            int attestationVersion =
                    asInt(
                            keyDescription.getObjectAt(index++)
                    );

            SecurityLevel attestationSecurityLevel =
                    SecurityLevel.fromInt(
                            asInt(
                                    keyDescription.getObjectAt(index++)
                            )
                    );

            int keyMintVersion =
                    asInt(
                            keyDescription.getObjectAt(index++)
                    );

            SecurityLevel keyMintSecurityLevel =
                    SecurityLevel.fromInt(
                            asInt(
                                    keyDescription.getObjectAt(index++)
                            )
                    );

            byte[] challenge =
                    asOctets(
                            keyDescription.getObjectAt(index++)
                    );

            byte[] uniqueId =
                    asOctets(
                            keyDescription.getObjectAt(index++)
                    );

            ASN1Sequence softwareEnforced =
                    ASN1Sequence.getInstance(
                            keyDescription.getObjectAt(index++)
                    );

            ASN1Sequence hardwareEnforced =
                    ASN1Sequence.getInstance(
                            keyDescription.getObjectAt(index)
                    );

            AuthorizationData software =
                    parseAuthorizationList(
                            softwareEnforced
                    );

            AuthorizationData hardware =
                    parseAuthorizationList(
                            hardwareEnforced
                    );

            AuthorizationData merged =
                    mergeAuthorizationData(
                            software,
                            hardware
                    );

            return new Result(
                    true,
                    attestationVersion,
                    attestationSecurityLevel,
                    keyMintVersion,
                    keyMintSecurityLevel,
                    challenge,
                    uniqueId,
                    merged.rootOfTrust,
                    merged.algorithm,
                    merged.keySize,
                    merged.ecCurve,
                    merged.purposes,
                    merged.digests,
                    merged.paddings,
                    merged.origin,
                    merged.userAuthenticationRequired,
                    merged.authTimeout,
                    merged.unlockedDeviceRequired,
                    merged.trustedUserPresenceRequired,
                    merged.trustedConfirmationRequired,
                    merged.osVersion,
                    merged.osPatchLevel,
                    merged.vendorPatchLevel,
                    merged.bootPatchLevel,
                    merged.brand,
                    merged.device,
                    merged.manufacturer,
                    merged.model,
                    merged.product,
                    merged.serial,
                    merged.applicationId,
                    hardware.rawTags,
                    software.rawTags
            );

        } catch (Exception e) {
            throw new IllegalStateException(
                    "Unable to parse Android Key Attestation",
                    e
            );
        }
    }

    /*
     * ---------------------------------------------------------
     * AuthorizationList
     * ---------------------------------------------------------
     *
     * Important tags:
     *
     * 1   purpose
     * 2   algorithm
     * 3   keySize
     * 5   digest
     * 6   padding
     * 10  ecCurve
     * 503 noAuthRequired
     * 504 userAuthType
     * 505 authTimeout
     * 506 allowWhileOnBody
     * 507 trustedUserPresenceRequired
     * 508 trustedConfirmationRequired
     * 509 unlockedDeviceRequired
     * 601 creationDateTime
     * 702 origin
     * 704 rootOfTrust
     * 705 osVersion
     * 706 osPatchLevel
     * 709 attestationApplicationId
     * 710 attestationIdBrand
     * 711 attestationIdDevice
     * 712 attestationIdProduct
     * 713 attestationIdSerial
     * 714 attestationIdImei
     * 715 attestationIdMeid
     * 716 attestationIdManufacturer
     * 717 attestationIdModel
     * 718 vendorPatchLevel
     * 719 bootPatchLevel
     */

    private static final class AuthorizationData {

        Integer algorithm;
        Integer keySize;
        Integer ecCurve;

        List<Integer> purposes =
                new ArrayList<>();

        List<Integer> digests =
                new ArrayList<>();

        List<Integer> paddings =
                new ArrayList<>();

        KeyOrigin origin =
                KeyOrigin.UNKNOWN;

        Boolean userAuthenticationRequired;

        Long authTimeout;

        Boolean unlockedDeviceRequired;

        Boolean trustedUserPresenceRequired;

        Boolean trustedConfirmationRequired;

        Integer osVersion;
        Integer osPatchLevel;
        Integer vendorPatchLevel;
        Integer bootPatchLevel;

        String brand;
        String device;
        String manufacturer;
        String model;
        String product;
        String serial;

        RootOfTrust rootOfTrust;

        AttestationApplicationId applicationId;

        Map<Integer, byte[]> rawTags =
                new LinkedHashMap<>();
    }

    private static AuthorizationData parseAuthorizationList(
            ASN1Sequence sequence
    ) {

        AuthorizationData data =
                new AuthorizationData();

        for (int i = 0; i < sequence.size(); i++) {

            ASN1TaggedObject tag =
                    ASN1TaggedObject.getInstance(
                            sequence.getObjectAt(i)
                    );

            int tagNo =
                    tag.getTagNo();

            try {
                switch (tagNo) {

                    case 1:
                        data.purposes.addAll(
                                readIntegerSet(tag)
                        );
                        break;

                    case 2:
                        data.algorithm =
                                readTaggedInteger(tag);
                        break;

                    case 3:
                        data.keySize =
                                readTaggedInteger(tag);
                        break;

                    case 5:
                        data.digests.addAll(
                                readIntegerSet(tag)
                        );
                        break;

                    case 6:
                        data.paddings.addAll(
                                readIntegerSet(tag)
                        );
                        break;

                    case 10:
                        data.ecCurve =
                                readTaggedInteger(tag);
                        break;

                    case 504:
                        /*
                         * UserAuthenticationType
                         */
                        data.userAuthenticationRequired =
                                true;
                        break;

                    case 505:
                        data.authTimeout =
                                readTaggedLong(tag);
                        break;

                    case 507:
                        data.trustedUserPresenceRequired =
                                true;
                        break;

                    case 508:
                        data.trustedConfirmationRequired =
                                true;
                        break;

                    case 509:
                        data.unlockedDeviceRequired =
                                true;
                        break;

                    case 702:
                        int origin =
                                readTaggedInteger(tag);

                        data.origin =
                                KeyOrigin.fromInt(origin);
                        break;

                    case 704:
                        data.rootOfTrust =
                                parseRootOfTrust(tag);
                        break;

                    case 705:
                        data.osVersion =
                                readTaggedInteger(tag);
                        break;

                    case 706:
                        data.osPatchLevel =
                                readTaggedInteger(tag);
                        break;

                    case 709:
                        data.applicationId =
                                parseApplicationId(tag);
                        break;

                    case 710:
                        data.brand =
                                readTaggedString(tag);
                        break;

                    case 711:
                        data.device =
                                readTaggedString(tag);
                        break;

                    case 713:
                        data.serial =
                                readTaggedString(tag);
                        break;

                    case 716:
                        data.manufacturer =
                                readTaggedString(tag);
                        break;

                    case 717:
                        data.model =
                                readTaggedString(tag);
                        break;

                    case 718:
                        data.vendorPatchLevel =
                                readTaggedInteger(tag);
                        break;

                    case 719:
                        data.bootPatchLevel =
                                readTaggedInteger(tag);
                        break;

                    default:
                        /*
                         * Raw value so nothing gets silently lost.
                         */
                        data.rawTags.put(
                                tagNo,
                                tag.getEncoded()
                        );
                        break;
                }

            } catch (Exception ignored) {
                /*
                 * Keep raw tag if a vendor/version-specific
                 * field cannot be decoded.
                 */
                try {
                    data.rawTags.put(
                            tagNo,
                            tag.getEncoded()
                    );
                } catch (Exception ignoredAgain) {
                    // ignore
                }
            }
        }

        return data;
    }

    private static AuthorizationData mergeAuthorizationData(
            AuthorizationData software,
            AuthorizationData hardware
    ) {

        AuthorizationData result =
                new AuthorizationData();

        result.algorithm =
                firstNonNull(
                        hardware.algorithm,
                        software.algorithm
                );

        result.keySize =
                firstNonNull(
                        hardware.keySize,
                        software.keySize
                );

        result.ecCurve =
                firstNonNull(
                        hardware.ecCurve,
                        software.ecCurve
                );

        result.purposes.addAll(
                hardware.purposes
        );

        if (result.purposes.isEmpty()) {
            result.purposes.addAll(
                    software.purposes
            );
        }

        result.digests.addAll(
                hardware.digests
        );

        if (result.digests.isEmpty()) {
            result.digests.addAll(
                    software.digests
            );
        }

        result.paddings.addAll(
                hardware.paddings
        );

        if (result.paddings.isEmpty()) {
            result.paddings.addAll(
                    software.paddings
            );
        }

        result.origin =
                hardware.origin != KeyOrigin.UNKNOWN
                        ? hardware.origin
                        : software.origin;

        result.userAuthenticationRequired =
                hardware.userAuthenticationRequired != null
                        ? hardware.userAuthenticationRequired
                        : software.userAuthenticationRequired;

        result.authTimeout =
                firstNonNull(
                        hardware.authTimeout,
                        software.authTimeout
                );

        result.unlockedDeviceRequired =
                hardware.unlockedDeviceRequired != null
                        ? hardware.unlockedDeviceRequired
                        : software.unlockedDeviceRequired;

        result.trustedUserPresenceRequired =
                hardware.trustedUserPresenceRequired != null
                        ? hardware.trustedUserPresenceRequired
                        : software.trustedUserPresenceRequired;

        result.trustedConfirmationRequired =
                hardware.trustedConfirmationRequired != null
                        ? hardware.trustedConfirmationRequired
                        : software.trustedConfirmationRequired;

        result.osVersion =
                firstNonNull(
                        hardware.osVersion,
                        software.osVersion
                );

        result.osPatchLevel =
                firstNonNull(
                        hardware.osPatchLevel,
                        software.osPatchLevel
                );

        result.vendorPatchLevel =
                firstNonNull(
                        hardware.vendorPatchLevel,
                        software.vendorPatchLevel
                );

        result.bootPatchLevel =
                firstNonNull(
                        hardware.bootPatchLevel,
                        software.bootPatchLevel
                );

        result.brand =
                firstNonNull(
                        hardware.brand,
                        software.brand
                );

        result.device =
                firstNonNull(
                        hardware.device,
                        software.device
                );

        result.manufacturer =
                firstNonNull(
                        hardware.manufacturer,
                        software.manufacturer
                );

        result.model =
                firstNonNull(
                        hardware.model,
                        software.model
                );

        result.product =
                firstNonNull(
                        hardware.product,
                        software.product
                );

        result.serial =
                firstNonNull(
                        hardware.serial,
                        software.serial
                );

        result.rootOfTrust =
                hardware.rootOfTrust != null
                        ? hardware.rootOfTrust
                        : software.rootOfTrust;

        result.applicationId =
                hardware.applicationId != null
                        ? hardware.applicationId
                        : software.applicationId;

        return result;
    }

    private static RootOfTrust parseRootOfTrust(
            ASN1TaggedObject taggedObject
    ) {

        ASN1Sequence sequence =
                ASN1Sequence.getInstance(
                        taggedObject,
                        true
                );

        if (sequence.size() < 3) {
            throw new IllegalStateException(
                    "Invalid RootOfTrust"
            );
        }

        byte[] verifiedBootKey =
                ASN1OctetString.getInstance(
                        sequence.getObjectAt(0)
                ).getOctets();

        boolean deviceLocked =
                ASN1Boolean.getInstance(
                        sequence.getObjectAt(1)
                ).isTrue();

        int verifiedBootState =
                ASN1Enumerated.getInstance(
                        sequence.getObjectAt(2)
                ).getValue().intValue();

        byte[] verifiedBootHash = null;

        if (sequence.size() >= 4) {
            verifiedBootHash =
                    ASN1OctetString.getInstance(
                            sequence.getObjectAt(3)
                    ).getOctets();
        }

        return new RootOfTrust(
                verifiedBootKey,
                deviceLocked,
                VerifiedBootState.fromInt(
                        verifiedBootState
                ),
                verifiedBootHash
        );
    }

    /*
     * AttestationApplicationId ::= SEQUENCE {
     *     packageInfos SET OF PackageInfo,
     *     signatureDigests SET OF OCTET STRING
     * }
     *
     * PackageInfo ::= SEQUENCE {
     *     packageName OCTET STRING,
     *     version INTEGER
     * }
     */
    private static AttestationApplicationId parseApplicationId(
            ASN1TaggedObject tag
    ) {
        try {
            /*
             * Tag 709:
             *
             * [709] EXPLICIT OCTET STRING
             *
             * داخل OCTET STRING:
             *
             * DER(AttestationApplicationId)
             */

            ASN1OctetString octetString =
                    ASN1OctetString.getInstance(
                            tag.getExplicitBaseObject()
                    );

            byte[] encodedApplicationId =
                    octetString.getOctets();

            ASN1Primitive primitive =
                    ASN1Primitive.fromByteArray(
                            encodedApplicationId
                    );

            ASN1Sequence applicationId =
                    ASN1Sequence.getInstance(
                            primitive
                    );

            if (applicationId.size() != 2) {
                throw new IllegalStateException(
                        "Invalid AttestationApplicationId. Expected 2 elements, got "
                                + applicationId.size()
                );
            }

            /*
             * element 0:
             *
             * SET OF PackageInfo
             */
            ASN1Set packageSet =
                    ASN1Set.getInstance(
                            applicationId.getObjectAt(0)
                    );

            /*
             * element 1:
             *
             * SET OF OCTET STRING
             *
             * SHA-256 digests of APK signing certificates
             */
            ASN1Set digestSet =
                    ASN1Set.getInstance(
                            applicationId.getObjectAt(1)
                    );

            List<PackageInfo> packages =
                    new ArrayList<>();

            for (int i = 0; i < packageSet.size(); i++) {

                ASN1Sequence packageInfo =
                        ASN1Sequence.getInstance(
                                packageSet.getObjectAt(i)
                        );

                if (packageInfo.size() != 2) {
                    continue;
                }

                ASN1OctetString packageNameOctets =
                        ASN1OctetString.getInstance(
                                packageInfo.getObjectAt(0)
                        );

                String packageName =
                        new String(
                                packageNameOctets.getOctets(),
                                java.nio.charset.StandardCharsets.UTF_8
                        );

                long version =
                        ASN1Integer
                                .getInstance(
                                        packageInfo.getObjectAt(1)
                                )
                                .getValue()
                                .longValue();

                packages.add(
                        new PackageInfo(
                                packageName,
                                version
                        )
                );
            }

            List<byte[]> signatureDigests =
                    new ArrayList<>();

            for (int i = 0; i < digestSet.size(); i++) {

                ASN1OctetString digest =
                        ASN1OctetString.getInstance(
                                digestSet.getObjectAt(i)
                        );

                signatureDigests.add(
                        digest.getOctets()
                );
            }

            return new AttestationApplicationId(
                    packages,
                    signatureDigests
            );

        } catch (Exception e) {
            throw new IllegalStateException(
                    "Unable to parse AttestationApplicationId",
                    e
            );
        }
    }
    private static List<Integer> readIntegerSet(
            ASN1TaggedObject tag
    ) {

        ASN1Set set =
                ASN1Set.getInstance(
                        tag,
                        false
                );

        List<Integer> values =
                new ArrayList<>();

        for (int i = 0; i < set.size(); i++) {
            values.add(
                    ASN1Integer
                            .getInstance(
                                    set.getObjectAt(i)
                            )
                            .getValue()
                            .intValue()
            );
        }

        return values;
    }

    private static int readTaggedInteger(
            ASN1TaggedObject tag
    ) {

        ASN1Encodable object =
                getTaggedObject(
                        tag
                );

        return ASN1Integer
                .getInstance(object)
                .getValue()
                .intValue();
    }

    private static long readTaggedLong(
            ASN1TaggedObject tag
    ) {

        ASN1Encodable object =
                getTaggedObject(
                        tag
                );

        return ASN1Integer
                .getInstance(object)
                .getValue()
                .longValue();
    }

    private static String readTaggedString(
            ASN1TaggedObject tag
    ) {

        byte[] bytes =
                ASN1OctetString
                        .getInstance(
                                getTaggedObject(tag)
                        )
                        .getOctets();

        return new String(
                bytes,
                java.nio.charset.StandardCharsets.UTF_8
        );
    }

    private static ASN1Encodable getTaggedObject(
            ASN1TaggedObject tag
    ) {
        return tag.getExplicitBaseObject();
    }

    private static int asInt(
            ASN1Encodable value
    ) {

        if (value instanceof ASN1Enumerated) {
            return ((ASN1Enumerated) value)
                    .getValue()
                    .intValue();
        }

        if (value instanceof ASN1Integer) {
            return ((ASN1Integer) value)
                    .getValue()
                    .intValue();
        }

        throw new IllegalArgumentException(
                "Expected ASN1Enumerated or ASN1Integer, got: "
                        + value.getClass().getName()
        );
    }

    private static byte[] asOctets(
            ASN1Encodable value
    ) {

        return ASN1OctetString
                .getInstance(value)
                .getOctets();
    }

    private static <T> T firstNonNull(
            T a,
            T b
    ) {
        return a != null ? a : b;
    }

    private static byte[] cloneBytes(
            byte[] value
    ) {
        return value == null
                ? null
                : value.clone();
    }

    /*
     * ---------------------------------------------------------
     * Helpers for strict local validation
     * ---------------------------------------------------------
     */

    public static boolean challengeMatches(
            Result result,
            byte[] expectedChallenge
    ) {

        if (result == null
                || expectedChallenge == null) {
            return false;
        }

        return MessageDigest.isEqual(
                result.getAttestationChallenge(),
                expectedChallenge
        );
    }

    public static boolean packageMatches(
            Result result,
            String expectedPackage
    ) {

        if (result == null
                || result.getApplicationId() == null
                || expectedPackage == null) {
            return false;
        }

        for (PackageInfo info :
                result.getApplicationId().getPackages()) {

            if (expectedPackage.equals(
                    info.getPackageName()
            )) {
                return true;
            }
        }

        return false;
    }

    public static boolean certificateDigestMatches(
            Result result,
            byte[] expectedSha256
    ) {

        if (result == null
                || result.getApplicationId() == null
                || expectedSha256 == null) {
            return false;
        }

        for (byte[] digest :
                result.getApplicationId()
                        .getSignatureDigests()) {

            if (MessageDigest.isEqual(
                    digest,
                    expectedSha256
            )) {
                return true;
            }
        }

        return false;
    }

    public static String toBase64(
            byte[] bytes
    ) {

        return bytes == null
                ? null
                : Base64.encodeToString(
                bytes,
                Base64.NO_WRAP
        );
    }

    public static String toHex(
            byte[] bytes
    ) {

        if (bytes == null) {
            return null;
        }

        StringBuilder sb =
                new StringBuilder(
                        bytes.length * 2
                );

        for (byte b : bytes) {
            sb.append(
                    String.format(
                            "%02x",
                            b & 0xff
                    )
            );
        }

        return sb.toString();
    }

    public static String resultToString(Result result) {
        if (result == null) {
            return "result = null";
        }

        StringBuilder sb = new StringBuilder();

        sb.append("validExtension = ")
                .append(result.isValidExtension()).append('\n');

        sb.append("attestationVersion = ")
                .append(result.getAttestationVersion()).append('\n');

        sb.append("attestationSecurityLevel = ")
                .append(result.getAttestationSecurityLevel()).append('\n');

        sb.append("keyMintVersion = ")
                .append(result.getKeyMintVersion()).append('\n');

        sb.append("keyMintSecurityLevel = ")
                .append(result.getKeyMintSecurityLevel()).append('\n');

        sb.append("attestationChallenge = ")
                .append(toHex(result.getAttestationChallenge())).append('\n');

        sb.append("attestationChallengeBase64 = ")
                .append(toBase64(result.getAttestationChallenge())).append('\n');

        sb.append("uniqueId = ")
                .append(toHex(result.getUniqueId())).append('\n');

        sb.append("algorithm = ")
                .append(result.getAlgorithm()).append('\n');

        sb.append("keySize = ")
                .append(result.getKeySize()).append('\n');

        sb.append("ecCurve = ")
                .append(result.getEcCurve()).append('\n');

        sb.append("purposes = ")
                .append(result.getPurposes()).append('\n');

        sb.append("digests = ")
                .append(result.getDigests()).append('\n');

        sb.append("paddings = ")
                .append(result.getPaddings()).append('\n');

        sb.append("origin = ")
                .append(result.getOrigin()).append('\n');

        sb.append("userAuthenticationRequired = ")
                .append(result.getUserAuthenticationRequired()).append('\n');

        sb.append("authTimeout = ")
                .append(result.getAuthTimeout()).append('\n');

        sb.append("unlockedDeviceRequired = ")
                .append(result.getUnlockedDeviceRequired()).append('\n');

        sb.append("trustedUserPresenceRequired = ")
                .append(result.getTrustedUserPresenceRequired()).append('\n');

        sb.append("trustedConfirmationRequired = ")
                .append(result.getTrustedConfirmationRequired()).append('\n');

        sb.append("osVersion = ")
                .append(result.getOsVersion()).append('\n');

        sb.append("osPatchLevel = ")
                .append(result.getOsPatchLevel()).append('\n');

        sb.append("vendorPatchLevel = ")
                .append(result.getVendorPatchLevel()).append('\n');

        sb.append("bootPatchLevel = ")
                .append(result.getBootPatchLevel()).append('\n');

        sb.append("brand = ")
                .append(result.getBrand()).append('\n');

        sb.append("device = ")
                .append(result.getDevice()).append('\n');

        sb.append("manufacturer = ")
                .append(result.getManufacturer()).append('\n');

        sb.append("model = ")
                .append(result.getModel()).append('\n');

        sb.append("product = ")
                .append(result.getProduct()).append('\n');

        sb.append("serial = ")
                .append(result.getSerial()).append('\n');

        // Root Of Trust
        RootOfTrust root = result.getRootOfTrust();

        if (root == null) {
            sb.append("rootOfTrust = null\n");
        } else {
            sb.append("rootOfTrust.verifiedBootKey = ")
                    .append(toHex(root.getVerifiedBootKey()))
                    .append('\n');

            sb.append("rootOfTrust.verifiedBootKeyBase64 = ")
                    .append(toBase64(root.getVerifiedBootKey()))
                    .append('\n');

            sb.append("rootOfTrust.deviceLocked = ")
                    .append(root.isDeviceLocked())
                    .append('\n');

            sb.append("rootOfTrust.verifiedBootState = ")
                    .append(root.getVerifiedBootState())
                    .append('\n');

            sb.append("rootOfTrust.verifiedBootHash = ")
                    .append(toHex(root.getVerifiedBootHash()))
                    .append('\n');

            sb.append("rootOfTrust.verifiedBootHashBase64 = ")
                    .append(toBase64(root.getVerifiedBootHash()))
                    .append('\n');
        }

        // Application ID
        AttestationApplicationId appId =
                result.getApplicationId();

        if (appId == null) {
            sb.append("applicationId = null\n");
        } else {

            sb.append("applicationId.packageCount = ")
                    .append(appId.getPackages().size())
                    .append('\n');

            for (int i = 0;
                 i < appId.getPackages().size();
                 i++) {

                PackageInfo pkg =
                        appId.getPackages().get(i);

                sb.append("applicationId.package[")
                        .append(i)
                        .append("].name = ")
                        .append(pkg.getPackageName())
                        .append('\n');

                sb.append("applicationId.package[")
                        .append(i)
                        .append("].version = ")
                        .append(pkg.getVersion())
                        .append('\n');
            }

            sb.append("applicationId.signatureDigestCount = ")
                    .append(appId.getSignatureDigests().size())
                    .append('\n');

            for (int i = 0;
                 i < appId.getSignatureDigests().size();
                 i++) {

                byte[] digest =
                        appId.getSignatureDigests().get(i);

                sb.append("applicationId.signatureDigest[")
                        .append(i)
                        .append("] = ")
                        .append(toHex(digest))
                        .append('\n');

                sb.append("applicationId.signatureDigest[")
                        .append(i)
                        .append("].base64 = ")
                        .append(toBase64(digest))
                        .append('\n');
            }
        }

        // Raw hardware tags
        Map<Integer, byte[]> hardwareTags =
                result.getRawHardwareTags();

        if (hardwareTags == null || hardwareTags.isEmpty()) {
            sb.append("rawHardwareTags = empty\n");
        } else {
            for (Map.Entry<Integer, byte[]> entry :
                    hardwareTags.entrySet()) {

                sb.append("rawHardwareTag[")
                        .append(entry.getKey())
                        .append("] = ")
                        .append(toHex(entry.getValue()))
                        .append('\n');
            }
        }

        // Raw software tags
        Map<Integer, byte[]> softwareTags =
                result.getRawSoftwareTags();

        if (softwareTags == null || softwareTags.isEmpty()) {
            sb.append("rawSoftwareTags = empty\n");
        } else {
            for (Map.Entry<Integer, byte[]> entry :
                    softwareTags.entrySet()) {

                sb.append("rawSoftwareTag[")
                        .append(entry.getKey())
                        .append("] = ")
                        .append(toHex(entry.getValue()))
                        .append('\n');
            }
        }

        return sb.toString();
    }
}