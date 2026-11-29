/*
 * Copyright 2026 EhViewer Contributors
 *
 * This file is part of EhViewer
 *
 * EhViewer is free software: you can redistribute it and/or modify it under the
 * terms of the GNU General Public License as published by the Free Software
 * Foundation, either version 3 of the License, or (at your option) any later
 * version.
 *
 * EhViewer is distributed in the hope that it will be useful, but WITHOUT ANY
 * WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR
 * A PARTICULAR PURPOSE. See the GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License along with
 * EhViewer. If not, see <https://www.gnu.org/licenses/>.
 */
package com.hippo.ehviewer.client

import android.util.Log
import com.hippo.ehviewer.BuildConfig
import com.hippo.ehviewer.EhApplication
import com.hippo.ehviewer.Settings
import java.time.Duration
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject

/**
 * Optional message shown once on startup.
 *
 * The content lives in `notification.json` in the repository, next to the app
 * sources, so publishing a notice needs no release. Two conditions must both
 * hold before anything is shown:
 *
 *  - the file exists and parses, and
 *  - its `versionCode` matches the running build exactly.
 *
 * The exact match is the point: a notice written for one build must not reappear
 * on an unrelated one, and after an update the previous notice stops applying
 * without anyone having to remember to delete it.
 *
 * A notice is shown at most once per (versionCode, id) pair. Bumping `id` inside
 * the same version is how a corrected notice is delivered again.
 */
object StartupNotice {
    private const val TAG = "StartupNotice"

    /**
     * Raw URL of the notice file.
     *
     * Served from the repository itself rather than the proxy endpoint so the
     * notice does not depend on ECH or on the endpoint being reachable.
     * raw.githubusercontent.com is itself blocked on some networks, but this is a
     * cosmetic feature: when the fetch fails nothing is shown and the app
     * continues normally.
     */
    private const val NOTICE_URL =
        "https://raw.githubusercontent.com/Hana-ame/EhViewer/master/notification.json"

    /**
     * Client for the notice fetch.
     *
     * Derived from the same base as the rest of the app so it inherits the
     * camouflage socket factory: raw.githubusercontent.com is reset on a plain
     * ClientHello here and only completes under a decoy SNI, so a freshly built
     * client without that factory would never fetch anything. Timeouts stay
     * short because a missing notice must not delay startup.
     */
    private val client: OkHttpClient by lazy {
        EhApplication.nonCacheOkHttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(4))
            .readTimeout(Duration.ofSeconds(4))
            .callTimeout(Duration.ofSeconds(6))
            .retryOnConnectionFailure(false)
            .build()
    }

    /** A notice that should be displayed. */
    data class Notice(val id: String, val title: String, val message: String)

    /**
     * Fetches the notice and returns it when it applies to this build and has not
     * been shown yet. Returns null in every other case, including any failure.
     */
    suspend fun fetch(): Notice? = withContext(Dispatchers.IO) {
        val payload = runCatching { download() }.getOrNull() ?: return@withContext null
        val notice = runCatching { parse(payload) }
            .onFailure { Log.w(TAG, "ignoring malformed notification.json", it) }
            .getOrNull()
            ?: return@withContext null
        if (Settings.hasSeenStartupNotice(notice.id)) {
            Log.d(TAG, "notice ${notice.id} already shown")
            return@withContext null
        }
        notice
    }

    /** Records that [id] was displayed, so it is not shown again. */
    fun markSeen(id: String) = Settings.markStartupNoticeSeen(id)

    private fun download(): String {
        val request = Request.Builder().url(NOTICE_URL).build()
        return client.newCall(request).execute().use { response ->
            // A missing file is the normal "no notice" state, not an error: 404
            // means the repository simply does not carry one right now.
            if (!response.isSuccessful) {
                if (response.code != 404) Log.w(TAG, "notification.json returned ${response.code}")
                throw IllegalStateException("HTTP ${response.code}")
            }
            response.body.string()
        }
    }

    private fun parse(payload: String): Notice? {
        val json = JSONObject(payload)

        // Absent or mismatched versionCode means this notice was not written for
        // the running build, so it does not apply. A missing field is treated the
        // same way rather than as "all versions".
        val target = json.optInt("versionCode", -1)
        if (target != BuildConfig.VERSION_CODE.toInt()) {
            Log.d(TAG, "notice targets versionCode $target, running ${BuildConfig.VERSION_CODE}")
            return null
        }

        val enabled = json.optBoolean("enabled", true)
        if (!enabled) return null

        val message = json.optString("message").trim()
        if (message.isEmpty()) return null

        val title = json.optString("title").trim().ifEmpty { "Notice" }
        // The id defaults to the versionCode, which keeps the "once per version"
        // behaviour for notices that do not bother setting one.
        val id = json.optString("id").trim().ifEmpty { "v$target" }
        return Notice(id, title, message)
    }
}
