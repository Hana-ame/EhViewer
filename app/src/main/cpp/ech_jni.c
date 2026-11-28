/*
 * Copyright 2026 EhViewer Contributors
 *
 * This file is part of EhViewer
 *
 * EhViewer is free software: you can redistribute it and/or
 * modify it under the terms of the GNU General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * EhViewer is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
 * or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for
 * more details.
 *
 * You should have received a copy of the GNU General Public License along with
 * EhViewer. If not, see <https://www.gnu.org/licenses/>.
 */

#include <android/log.h>
#include <dlfcn.h>
#include <jni.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "ehviewer.h"

#define LOG_TAG "EchNative"

// CMakeLists.txt builds with -fvisibility=hidden. JNIEXPORT normally expands to
// __attribute__((visibility("default"))) via jni.h, but state it explicitly:
// these are the symbols System.loadLibrary + RegisterNatives/lookup resolve,
// and a silently hidden one presents as UnsatisfiedLinkError at runtime.
#if defined(__GNUC__)
#define ECH_JNI_EXPORT JNIEXPORT __attribute__((visibility("default")))
#else
#define ECH_JNI_EXPORT JNIEXPORT
#endif

typedef void (*fn_ech_init_t)(void);
typedef int (*fn_ech_init_sync_t)(void);
typedef int (*fn_ech_init_ready_t)(void);
typedef char *(*fn_ech_init_last_error_t)(void);
typedef void (*fn_ech_set_ip_mode_t)(const char *);
typedef void (*fn_ech_set_doh_url_t)(const char *);
typedef int (*fn_ech_do_request_t)(
    const char *req_json,
    const unsigned char *req_body,
    int req_body_len,
    char **out_resp_json,
    unsigned char **out_resp_body,
    int *out_resp_body_len
);
typedef void (*fn_ech_free_string_t)(char *);
typedef void (*fn_ech_free_bytes_t)(void *);

static pthread_once_t g_ech_once = PTHREAD_ONCE_INIT;
static void *g_ech_handle = NULL;
static fn_ech_init_t g_ech_init = NULL;
static fn_ech_init_sync_t g_ech_init_sync = NULL;
static fn_ech_init_ready_t g_ech_init_ready = NULL;
static fn_ech_init_last_error_t g_ech_init_last_error = NULL;
static fn_ech_set_ip_mode_t g_ech_set_ip_mode = NULL;
static fn_ech_set_doh_url_t g_ech_set_doh_url = NULL;
static fn_ech_do_request_t g_ech_do_request = NULL;
static fn_ech_free_string_t g_ech_free_string = NULL;
static fn_ech_free_bytes_t g_ech_free_bytes = NULL;

static void ech_load_once(void) {
    g_ech_handle = dlopen("libech.so", RTLD_NOW | RTLD_LOCAL);
    if (g_ech_handle == NULL) {
        LOGW("dlopen(libech.so) failed: %s", dlerror());
        return;
    }

    g_ech_init = (fn_ech_init_t)dlsym(g_ech_handle, "ECHInit");
    g_ech_init_sync = (fn_ech_init_sync_t)dlsym(g_ech_handle, "ECHInitSync");
    g_ech_init_ready = (fn_ech_init_ready_t)dlsym(g_ech_handle, "ECHInitReady");
    g_ech_init_last_error = (fn_ech_init_last_error_t)dlsym(g_ech_handle, "ECHInitLastError");
    g_ech_set_doh_url = (fn_ech_set_doh_url_t)dlsym(g_ech_handle, "ECHSetDohURL");
    g_ech_set_ip_mode = (fn_ech_set_ip_mode_t)dlsym(g_ech_handle, "ECHSetIPMode");
    g_ech_do_request = (fn_ech_do_request_t)dlsym(g_ech_handle, "ECHDoRequest");
    g_ech_free_string = (fn_ech_free_string_t)dlsym(g_ech_handle, "ECHFreeString");
    g_ech_free_bytes = (fn_ech_free_bytes_t)dlsym(g_ech_handle, "ECHFreeBytes");

    if (g_ech_do_request == NULL || g_ech_free_string == NULL || g_ech_free_bytes == NULL) {
        LOGE("libech.so missing required symbols (ECHDoRequest/ECHFreeString/ECHFreeBytes)");
        dlclose(g_ech_handle);
        g_ech_handle = NULL;
        g_ech_do_request = NULL;
        return;
    }
    LOGI("libech.so loaded successfully");
}

static int ech_ensure_loaded(void) {
    pthread_once(&g_ech_once, ech_load_once);
    return g_ech_do_request != NULL;
}

ECH_JNI_EXPORT jboolean JNICALL
Java_com_hippo_ehviewer_jni_EchNative_nativeIsAvailable(JNIEnv *env, jobject thiz) {
    EH_UNUSED(env);
    EH_UNUSED(thiz);
    return ech_ensure_loaded() ? JNI_TRUE : JNI_FALSE;
}

ECH_JNI_EXPORT void JNICALL
Java_com_hippo_ehviewer_jni_EchNative_nativeInit(JNIEnv *env, jobject thiz) {
    EH_UNUSED(env);
    EH_UNUSED(thiz);
    if (ech_ensure_loaded() && g_ech_init != NULL) {
        g_ech_init();
    }
}

ECH_JNI_EXPORT jint JNICALL
Java_com_hippo_ehviewer_jni_EchNative_nativeInitReady(JNIEnv *env, jobject thiz) {
    EH_UNUSED(env);
    EH_UNUSED(thiz);
    if (!ech_ensure_loaded() || g_ech_init_ready == NULL) {
        return -1;
    }
    return (jint)g_ech_init_ready();
}

ECH_JNI_EXPORT jstring JNICALL
Java_com_hippo_ehviewer_jni_EchNative_nativeInitLastError(JNIEnv *env, jobject thiz) {
    EH_UNUSED(thiz);
    if (!ech_ensure_loaded() || g_ech_init_last_error == NULL) {
        return NULL;
    }
    char *err = g_ech_init_last_error();
    if (err == NULL) {
        return NULL;
    }
    jstring result = (*env)->NewStringUTF(env, err);
    g_ech_free_string(err);
    return result;
}

ECH_JNI_EXPORT void JNICALL
Java_com_hippo_ehviewer_jni_EchNative_nativeSetIpMode(JNIEnv *env, jobject thiz, jstring mode) {
    EH_UNUSED(thiz);
    if (!ech_ensure_loaded() || g_ech_set_ip_mode == NULL || mode == NULL) {
        return;
    }
    const char *c_mode = (*env)->GetStringUTFChars(env, mode, NULL);
    if (c_mode != NULL) {
        g_ech_set_ip_mode(c_mode);
        (*env)->ReleaseStringUTFChars(env, mode, c_mode);
    }
}

ECH_JNI_EXPORT void JNICALL
Java_com_hippo_ehviewer_jni_EchNative_nativeSetDohUrl(JNIEnv *env, jobject thiz, jstring url) {
    EH_UNUSED(thiz);
    if (!ech_ensure_loaded() || g_ech_set_doh_url == NULL || url == NULL) {
        return;
    }
    const char *c_url = (*env)->GetStringUTFChars(env, url, NULL);
    if (c_url != NULL) {
        g_ech_set_doh_url(c_url);
        (*env)->ReleaseStringUTFChars(env, url, c_url);
    }
}

ECH_JNI_EXPORT jobjectArray JNICALL
Java_com_hippo_ehviewer_jni_EchNative_nativeDoRequest(
    JNIEnv *env,
    jobject thiz,
    jstring req_json,
    jbyteArray req_body
) {
    EH_UNUSED(thiz);

    jclass obj_class = (*env)->FindClass(env, "java/lang/Object");
    if (obj_class == NULL) {
        return NULL;
    }
    jobjectArray result = (*env)->NewObjectArray(env, 2, obj_class, NULL);
    (*env)->DeleteLocalRef(env, obj_class);
    if (result == NULL) {
        return NULL;
    }

    if (!ech_ensure_loaded()) {
        jstring err = (*env)->NewStringUTF(env, "{\"status\":0,\"error\":\"libech.so not available\"}");
        (*env)->SetObjectArrayElement(env, result, 0, err);
        (*env)->DeleteLocalRef(env, err);
        return result;
    }

    if (req_json == NULL) {
        jstring err = (*env)->NewStringUTF(env, "{\"status\":0,\"error\":\"request json is null\"}");
        (*env)->SetObjectArrayElement(env, result, 0, err);
        (*env)->DeleteLocalRef(env, err);
        return result;
    }

    const char *c_req_json = (*env)->GetStringUTFChars(env, req_json, NULL);
    if (c_req_json == NULL) {
        return result;
    }

    jbyte *c_req_body = NULL;
    jsize req_body_len = 0;
    if (req_body != NULL) {
        req_body_len = (*env)->GetArrayLength(env, req_body);
        if (req_body_len > 0) {
            c_req_body = (*env)->GetByteArrayElements(env, req_body, NULL);
        }
    }

    char *out_resp_json = NULL;
    unsigned char *out_resp_body = NULL;
    int out_resp_body_len = 0;

    g_ech_do_request(
        c_req_json,
        (const unsigned char *)c_req_body,
        (int)req_body_len,
        &out_resp_json,
        &out_resp_body,
        &out_resp_body_len
    );

    if (c_req_body != NULL) {
        (*env)->ReleaseByteArrayElements(env, req_body, c_req_body, JNI_ABORT);
    }
    (*env)->ReleaseStringUTFChars(env, req_json, c_req_json);

    if (out_resp_json != NULL) {
        jstring meta = (*env)->NewStringUTF(env, out_resp_json);
        if (meta != NULL) {
            (*env)->SetObjectArrayElement(env, result, 0, meta);
            (*env)->DeleteLocalRef(env, meta);
        }
        g_ech_free_string(out_resp_json);
    }

    if (out_resp_body != NULL && out_resp_body_len > 0) {
        jbyteArray body_arr = (*env)->NewByteArray(env, (jsize)out_resp_body_len);
        if (body_arr != NULL) {
            (*env)->SetByteArrayRegion(env, body_arr, 0, (jsize)out_resp_body_len, (const jbyte *)out_resp_body);
            (*env)->SetObjectArrayElement(env, result, 1, body_arr);
            (*env)->DeleteLocalRef(env, body_arr);
        }
    }
    if (out_resp_body != NULL) {
        g_ech_free_bytes(out_resp_body);
    }

    return result;
}
