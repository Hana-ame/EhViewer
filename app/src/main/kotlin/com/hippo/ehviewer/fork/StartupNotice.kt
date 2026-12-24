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
 * or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License along with EhViewer.
 * If not, see <https://www.gnu.org/licenses/>.
 */
package com.hippo.ehviewer.fork

import android.app.Activity
import android.content.SharedPreferences
import android.util.Log
import androidx.appcompat.app.AlertDialog
import androidx.preference.PreferenceManager
import com.hippo.ehviewer.BuildConfig
import com.hippo.ehviewer.EhApplication
import java.io.IOException
import java.time.Duration
import java.util.Collections
import java.util.WeakHashMap
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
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
    private const val KEY_SEEN = "startup_notice_seen"

    /** Notice file sources, tried in order until one returns the JSON. */
    private val NOTICE_URLS = listOf(
        "https://raw.githubusercontent.com/Hana-ame/EhViewer/master/notification.json",
        "https://ghproxy.net/https://raw.githubusercontent.com/Hana-ame/EhViewer/master/notification.json",
        "https://proxy.moonchan.xyz/Hana-ame/EhViewer/master/notification.json?proxy_host=raw.githubusercontent.com",
    )

    /** Short timeouts: a missing notice must not delay startup. */
    private val client: OkHttpClient by lazy {
        EhApplication.nonCacheOkHttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(4))
            .readTimeout(Duration.ofSeconds(4))
            .callTimeout(Duration.ofSeconds(6))
            .retryOnConnectionFailure(false)
            .build()
    }

    private val shown = Collections.synchronizedMap(WeakHashMap<Activity, Boolean>())
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val prefs: SharedPreferences
        get() = PreferenceManager.getDefaultSharedPreferences(EhApplication.application)

    /** A notice that should be displayed. */
    data class Notice(val id: String, val title: String, val message: String)

    fun maybeShow(activity: Activity) {
        synchronized(shown) {
            if (shown.containsKey(activity)) return
            shown[activity] = true
        }
        scope.launch {
            val notice = fetch() ?: return@launch
            activity.runOnUiThread {
                if (activity.isFinishing || activity.isDestroyed) return@runOnUiThread
                AlertDialog.Builder(activity)
                    .setTitle(notice.title)
                    .setMessage(notice.message)
                    .setPositiveButton(android.R.string.ok) { _, _ -> markSeen(notice.id) }
                    // Back or outside tap counts as read too; otherwise it would
                    // come back on every launch.
                    .setOnDismissListener { markSeen(notice.id) }
                    .show()
            }
        }
    }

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
        if (hasSeen(notice.id)) {
            Log.d(TAG, "notice ${notice.id} already shown")
            return@withContext null
        }
        notice
    }

    private fun hasSeen(id: String): Boolean = prefs.getStringSet(KEY_SEEN, null)?.contains(id) == true

    /** Records that [id] was displayed, so it is not shown again. */
    private fun markSeen(id: String) {
        val ids = prefs.getStringSet(KEY_SEEN, null)?.toMutableSet() ?: mutableSetOf()
        if (ids.add(id)) {
            prefs.edit().putStringSet(KEY_SEEN, ids).apply()
        }
    }

    private fun download(): String {
        var lastError: Throwable? = null
        for (url in NOTICE_URLS) {
            val request = Request.Builder().url(url).build()
            try {
                client.newCall(request).execute().use { response ->
                    if (response.isSuccessful) {
                        return response.body.string()
                    }
                    // A 404 means this source has no notice right now; try the next one.
                    if (response.code != 404) Log.w(TAG, "notification.json returned ${response.code} from $url")
                    lastError = IllegalStateException("HTTP ${response.code} from $url")
                }
            } catch (e: IOException) {
                lastError = e
            }
        }
        throw lastError ?: IOException("No notice URL available")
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
