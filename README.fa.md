# VaultShield 1.0.0

[English](README.md)

VaultShield یک کتابخانهٔ Android و پلاگین Gradle است که هزینهٔ استخراج ایستای
رشته‌ها، ثابت‌های عددی، آرایه‌های بایت را
افزایش می‌دهد.

در زمان Build، literalهای علامت‌خورده از bytecode مربوط به provider حذف و با
payloadهای رمز‌شده جایگزین می‌شوند. در زمان اجرا، کد native مقدار را فقط برای
APKای رمزگشایی می‌کند که با گواهی مورد انتظار امضا شده باشد.

> **مرز امنیتی:** public key ذاتاً secret نیست. هیچ کلاینتی نمی‌تواند مقداری را
> که هنگام اجرا مصرف می‌کند برای مهاجمی که کنترل دستگاه و امکان مشاهدهٔ رفتار
> Runtime را دارد، برای همیشه پنهان کند. VaultShield یک لایهٔ دفاعی برای پرهزینه‌تر
> کردن استخراج ایستا، repackaging و hookهای سطحی است و غیرقابل‌استخراج‌بودن مقدار
> در زمان اجرا را تضمین نمی‌کند.

## روش استفاده

### Java

یک provider بدون آرگومان بسازید که دقیقاً یک literal مجاز داشته باشد:

```java
@VaultShield(id = "sample-string")
public static String protectedString() {
    return "Hello world";
}

@VaultShield(id = "sample-byte-array")
public static byte[] protectedByteArray() {
    return new byte[] {0x00, 0x2a, -1, Byte.MIN_VALUE, Byte.MAX_VALUE};
}

@VaultShield(id = "sample-byte")
public static byte protectedByte() {
    return -91;
}

@VaultShield(id = "sample-short")
public static short protectedShort() {
    return -23145;
}

@VaultShield(id = "sample-int")
public static int protectedInt() {
    return 0x6a39c52d;
}

@VaultShield(id = "sample-long")
public static long protectedLong() {
    return -72623859790382856L;
}

@VaultShield(id = "sample-float")
public static float protectedFloat() {
    return -73.625f;
}

@VaultShield(id = "sample-double")
public static double protectedDouble() {
    return 918273.6455463728d;
}
```

در `Application.onCreate()` و پیش از اولین خواندن مقدار محافظت‌شده، VaultShield
را initialize کنید:

```java
VaultShield.initialize(this, SecurityPolicy.REPORT_ONLY);
```

### Kotlin

برای propertyهای Kotlin، getter را annotate کنید و provider را بدون آرگومان
نگه دارید:

```kotlin
object ProtectedValues {
    @get:VaultShield(id = "sample-string")
    val protectedString: String
        get() = "Hello world"

    @get:VaultShield(id = "timeout-ms")
    val protectedLong: Long
        get() = 12_500L
}
```

از `const val` استفاده نکنید؛ compiler ممکن است مقدار آن را پیش از اجرای
transform در call siteها inline کند.

## قرارداد provider

هر provider باید بدون آرگومان باشد و دقیقاً یک literal قابل پشتیبانی در زمان
کامپایل داشته باشد. نقض این قرارداد باعث شکست Build می‌شود و VaultShield به
مقدار محافظت‌نشده fallback نمی‌کند.

| هدف Annotation | خروجی مجاز | محدودیت |
| --- | --- | --- |
| `@VaultShield` | `String` | یک string literal و حداکثر ۸۱۹۲ بایت UTF-8 |
| `@VaultShield` | `byte[]` | یک literal از نوع `new byte[]` یا `byteArrayOf` و حداکثر ۸۱۹۲ بایت |
| `@VaultShield` | `byte`، `short`، `int`، `long`، `float`، `double` | دقیقاً یک literal عددی |

موارد زیر عمداً رد می‌شوند:

- interpolation یا محاسبهٔ Runtime؛
- آرایه‌ای که از field یا method ساخته شده باشد؛
- branchهایی که می‌توانند چند مقدار تولید کنند؛
- providerهای `boolean` و `char`.

## نقش `id`

`id` نام Runtime یا محل lookup نیست و secret محسوب نمی‌شود. این مقدار فقط در
زمان Build برای domain separation مربوط به share مشتق‌شده، nonce و شناسهٔ
رمزنگاری استفاده می‌شود. Annotation و `id` پس از transform از bytecode حذف
می‌شوند.

برای هر مفهوم محافظت‌شده یک `id` پایدار و ترجیحاً یکتا انتخاب کنید. تغییر `id`
باعث تغییر payload تولیدشده نیز می‌شود.

## آماده‌سازی Release

1. digest SHA-256 گواهی‌ای را به‌دست آورید که APK نهایی را امضا می‌کند.
   در Google Play App Signing، digest گواهی **App signing key** لازم است، نه
   upload key:

   ```bash
   $ANDROID_HOME/build-tools/36.0.0/apksigner verify \
     --print-certs app-release.apk
   ```

2. propertyهای Release را تولید کنید:

   ```bash
   python3 tools/generate_release_properties.py \
     --signer-sha256 YOUR_64_HEX_CERT_DIGEST
   ```

3. مقدارهای تولیدشده را در `~/.gradle/gradle.properties` یا secret store سامانهٔ
   CI قرار دهید و هرگز commit نکنید:

   ```properties
   vault.nativeSeed=<64 hex characters>
   vault.buildSalt=<64 hex characters>
   vault.signerSha256=<64 hex characters>
   ```

4. variant نسخهٔ minified Release را بسازید:

   ```bash
   ./gradlew :app:assembleRelease
   ```

`vault.buildSalt` داخل APK قرار نمی‌گیرد. AAR native هیچ seed یا signer ثابتی
ندارد؛ capsuleهای مخصوص هر provider در bytecode اپ مصرف‌کننده ساخته می‌شوند و
native فقط capsule مربوط به provider منطبق را باز می‌کند. این سازوکار یک لایهٔ
obfuscation و integrity است، نه روشی برای نگهداری secret مطلق در اپلیکیشن
کلاینت.

## ممیزی APK نهایی

literalهای حساس واقعی را در فایل `forbidden-release-strings.txt`، هرکدام در یک
خط، قرار دهید و artifact واقعی Release را پس از R8 ممیزی کنید:

```bash
python3 tools/audit_apk.py \
  app/build/outputs/apk/release/app-release.apk \
  --forbidden-file forbidden-release-strings.txt \
  --forbid-brand
```

ممیزی در صورت مشاهدهٔ literal ممنوع، شکل خوانای شناخته‌شدهٔ
`VaultShield`/`ValueShield` یا نبودن `libn0.so` شکست می‌خورد. با فعال‌بودن
`--forbid-brand`، متن‌های برنددار Release نیز بررسی می‌شوند. این ممیزی را در
CI روی APK واقعی Release و پس از R8 اجرا کنید، نه روی Buildهای میانی.

## تست‌های مستقل

تست‌های مستقل رمزنگاری، تطبیق Java/C++، JNI در C++ و ممیزی APK را با دستور زیر
اجرا کنید:

```bash
./tools/run-host-selftests.sh
```
