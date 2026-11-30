-keepclassmembers class * implements android.os.Parcelable {
    public static final ** CREATOR;
}

-keepclasseswithmembernames,includedescriptorclasses class * {
    native <methods>;
}

-keepattributes LineNumberTable,SourceFile
-renamesourcefileattribute SourceFile

-repackageclasses
-allowaccessmodification
-overloadaggressively

# No JNI bridge in this variant: ECH is implemented in Kotlin on top of
# Conscrypt, so there are no native methods to protect from renaming.

# Conscrypt reads getNetworkSecurityPolicy() off the TrustManager via reflection
# to decide whether a hostname must use ECH. Keep it and keep the ECH client
# classes intact.
-keep class org.conscrypt.** { *; }
-keepclassmembers class com.hippo.ehviewer.client.ech.** {
    public org.conscrypt.NetworkSecurityPolicy getNetworkSecurityPolicy();
}
