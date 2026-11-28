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

# libech JNI bridge. The C side exports Java_com_hippo_ehviewer_jni_EchNative_*
# (see src/main/cpp/ech_jni.c), and JNI resolves those names at runtime against
# the *declaring class name*. R8's -repackageclasses above would otherwise move
# this class into the default package and the lookup would fail with
# UnsatisfiedLinkError. -keepclasseswithmembernames already keeps names for
# native methods, but this class is part of libech's published JNI contract and
# is also used from other consumers, so keep it explicitly.
-keep class com.hippo.ehviewer.jni.EchNative { *; }
