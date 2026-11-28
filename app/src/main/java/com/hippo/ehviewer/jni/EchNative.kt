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
package com.hippo.ehviewer.jni

import android.util.Log

object EchNative {
    private const val TAG = "EchNative"

    @Volatile
    private var loaded: Boolean = false

    init {
        loaded = runCatching {
            // libech.so provides ECHDoRequest & friends; the Java_* JNI thunks
            // live in libehviewer.so (src/main/cpp/ech_jni.c). Loading order
            // therefore matters: load ech first so the dlopen("libech.so") in
            // ech_jni.c can find it, then let the JNI call verify the surface.
            System.loadLibrary("ech")
            nativeIsAvailable()
        }.onFailure {
            Log.w(TAG, "libech.so unavailable; ECH transport disabled", it)
        }.getOrDefault(false)
    }

    val isAvailable: Boolean
        get() = loaded

    /**
     * Warms up the native ECH stack off the main thread.
     *
     * Purely an optimisation: `ECHDoRequest` fetches the ECH config lazily on
     * first use, so requests still work if this has not finished (or failed).
     */
    fun initAsync() {
        if (loaded) {
            nativeInit()
        }
    }

    fun doRequest(reqJson: String, reqBody: ByteArray?): Pair<String, ByteArray?> {
        val raw = nativeDoRequest(reqJson, reqBody)
        val meta = (raw?.getOrNull(0) as? String)
            ?: """{"status":0,"error":"empty native response"}"""
        val body = raw?.getOrNull(1) as? ByteArray
        return meta to body
    }

    /**
     * Configures the DoH resolver used for ECH bootstrap. Optional: libech ships
     * a working default, so this only exists for callers that need a specific
     * resolver (corporate DoH, a self-hosted endpoint, a pinned bootstrap IP).
     */
    fun setDohUrl(url: String) {
        if (loaded && url.isNotBlank()) {
            nativeSetDohUrl(url)
        }
    }

    /** Selects the upstream address family: "v4", "v6" or "dual". */
    fun setIpMode(mode: String) {
        if (loaded && mode.isNotBlank()) {
            nativeSetIpMode(mode)
        }
    }

    /** 1 = ready, 0 = still initialising, -1 = unavailable or failed. */
    fun initReady(): Int = if (loaded) nativeInitReady() else -1

    /** Last initialisation error reported by libech, or null. */
    fun lastInitError(): String? = if (loaded) nativeInitLastError() else null

    // The full libech surface is exposed even where this app does not use a
    // method itself: these functions are the JNI contract other consumers of
    // libech.so rely on, and the C side exports them all.
    private external fun nativeIsAvailable(): Boolean

    private external fun nativeInit()

    private external fun nativeInitReady(): Int

    private external fun nativeInitLastError(): String?

    private external fun nativeSetIpMode(mode: String)

    private external fun nativeSetDohUrl(url: String)

    private external fun nativeDoRequest(reqJson: String, reqBody: ByteArray?): Array<Any?>?
}
