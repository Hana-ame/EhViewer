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

    // DIAGNOSTIC BUILD: the native library is never loaded.
    //
    // This isolates whether a startup crash comes from libech at all. If this
    // build launches and the normal one does not, the fault is in the native
    // loading path (Go runtime init, dlopen, signal handler), not in the rest of
    // the ECH work. If this build also crashes, libech is innocent and the cause
    // is elsewhere (the upstream 1.8.14 merge, resources, R8, ...).
    init {
        Log.i(TAG, "DIAGNOSTIC BUILD: native ECH disabled on purpose; libech.so not loaded")
        loaded = false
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
        if (!loaded) return
        // libech spawns the Go runtime on first ECHInit; if that fails it throws
        // Error, not Exception, and an uncaught one on an IO coroutine would
        // crash the process. Warm-up is an optimisation only, so swallow it.
        runCatching { nativeInit() }.onFailure {
            Log.w(TAG, "libech init failed; ECH stays disabled", it)
        }
    }

    fun doRequest(reqJson: String, reqBody: ByteArray?): Pair<String, ByteArray?> {
        val raw = runCatching { nativeDoRequest(reqJson, reqBody) }.getOrElse {
            Log.w(TAG, "libech call failed", it)
            return """{"status":0,"error":"libech native call failed: ${it.message}"}""" to null
        }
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
            runCatching { nativeSetDohUrl(url) }.getOrNull()
        }
    }

    /** Selects the upstream address family: "v4", "v6" or "dual". */
    fun setIpMode(mode: String) {
        if (loaded && mode.isNotBlank()) {
            runCatching { nativeSetIpMode(mode) }.getOrNull()
        }
    }

    /** 1 = ready, 0 = still initialising, -1 = unavailable or failed. */
    fun initReady(): Int = if (loaded) runCatching { nativeInitReady() }.getOrDefault(-1) else -1

    /** Last initialisation error reported by libech, or null. */
    fun lastInitError(): String? = if (loaded) runCatching { nativeInitLastError() }.getOrNull() else null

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
