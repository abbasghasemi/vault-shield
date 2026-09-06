-repackageclasses 'x'
-allowaccessmodification
-adaptclassstrings
-renamesourcefileattribute SourceFile

# Do not log or persist results returned from protected providers.
-assumenosideeffects class android.util.Log {
    public static int v(...);
    public static int d(...);
    public static int i(...);
}
