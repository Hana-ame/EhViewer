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

import android.content.SharedPreferences
import android.util.Log
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import androidx.core.widget.doAfterTextChanged
import androidx.preference.PreferenceManager
import com.google.android.material.textfield.TextInputLayout
import com.hippo.ehviewer.EhApplication
import com.hippo.ehviewer.R
import java.time.Duration
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request

/**
 * Fork-only compatibility layer for mirror sites.
 *
 * All mirror-specific behaviour lives here so upstream files only need a few
 * single-line hooks (plus the runtime domain accessors in EhUrl).
 */
object MirrorCompat {
    private const val TAG = "MirrorCompat"

    const val DEFAULT_ENDPOINT = "ex.4545810.xyz"

    private const val KEY_ENDPOINT = "proxy_endpoint"
    private const val KEY_ENDPOINT_REMOTE = "proxy_endpoint_remote"
    private const val KEY_PREFER_REMOTE = "prefer_remote_endpoint"

    // TODO: repoint if the backend /endpoint route ends up on another host.
    // The route is not deployed yet; failures are silently ignored by design.
    private const val ENDPOINT_API_URL = "https://ex.4545810.xyz/endpoint"

    private const val THUMB_HOST = "ehgt.org"
    private val ORIGINAL_GALLERY_HOSTS = setOf(
        "e-hentai.org",
        "exhentai.org",
        "lofi.e-hentai.org",
        "upload.e-hentai.org",
    )
    private val DOMAIN_PATTERN = Regex(
        "^(?=.{1,253}${'$'})[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?" +
            "(\\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)+${'$'}",
    )

    private val bootstrapped = AtomicBoolean(false)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private val prefs: SharedPreferences
        get() = PreferenceManager.getDefaultSharedPreferences(EhApplication.application)

    private val client: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .proxySelector(EhApplication.ehProxySelector)
            .connectTimeout(Duration.ofSeconds(5))
            .readTimeout(Duration.ofSeconds(8))
            .callTimeout(Duration.ofSeconds(12))
            .retryOnConnectionFailure(false)
            .build()
    }

    val endpoint: String
        get() {
            val remote = endpointRemote
            return if (prefs.getBoolean(KEY_PREFER_REMOTE, false) && remote != null) remote else endpointPrimary
        }

    val endpointPrimary: String
        get() = normalizeEndpoint(prefs.getString(KEY_ENDPOINT, null)) ?: DEFAULT_ENDPOINT

    val endpointRemote: String?
        get() = prefs.getString(KEY_ENDPOINT_REMOTE, null)

    fun putEndpoint(value: String?) {
        val fallback = endpointRemote ?: DEFAULT_ENDPOINT
        prefs.edit().putString(KEY_ENDPOINT, normalizeEndpoint(value) ?: fallback).apply()
        // A manual choice wins immediately until the next health check
        putPreferRemoteEndpoint(false)
    }

    fun bootstrap() {
        if (!bootstrapped.compareAndSet(false, true)) return
        if (runCatching { EhApplication.application }.getOrNull() == null) {
            bootstrapped.set(false)
            return
        }
        scope.launch {
            checkAndUpdate()
        }
    }

    /**
     * Resolves HTML links that may be relative (`/g/...`) or protocol-relative
     * (`//host/...`) and routes original gallery hosts through the mirror endpoint.
     */
    fun resolveUrl(url: String): String {
        val absolute = when {
            url.startsWith("//") -> "https:$url"
            url.startsWith("/") -> "https://$endpoint$url"
            else -> url
        }
        val parsed = absolute.toHttpUrlOrNull() ?: return absolute
        return if (isGalleryHost(parsed.host)) {
            parsed.newBuilder().host(endpoint).build().toString()
        } else {
            absolute
        }
    }

    fun isGalleryHost(host: String): Boolean {
        val normalized = host.lowercase().trimEnd('.')
        return normalized == endpoint.lowercase() || normalized in ORIGINAL_GALLERY_HOSTS
    }

    fun torrentUrl(url: String): String {
        val normalizedUrl = when {
            url.startsWith("http://") || url.startsWith("https://") -> url
            url.startsWith("//") -> "https:$url"
            url.startsWith("/") -> "https://$endpoint$url"
            else -> "https://$url"
        }
        val httpUrl = normalizedUrl.toHttpUrlOrNull()
        return httpUrl?.newBuilder()?.host(endpoint)?.build()?.toString()
            ?: "https://$endpoint/${url.removePrefix("/")}"
    }

    fun thumbUrl(url: String): String {
        if (url.startsWith("http://") || url.startsWith("https://")) {
            val afterProto = url.substringAfter("://")
            var host = afterProto.substringBefore("/")
            val path = afterProto.substringAfter("/", "")
            if (host == "s.exhentai.org") {
                host = THUMB_HOST
            }
            return "https://$host/$path"
        }
        return "https://$THUMB_HOST/${url.trimStart('/')}"
    }

    fun inflateSignIn(inflater: LayoutInflater, container: ViewGroup?): View {
        val view = inflater.inflate(R.layout.scene_login_fork, container, false)
        val layout = view.findViewById<TextInputLayout>(R.id.proxy_endpoint_layout)
        val editText = view.findViewById<EditText>(R.id.proxy_endpoint)
        editText.setText(endpointPrimary)
        endpointRemote?.let { remote ->
            if (remote != endpointPrimary) {
                layout.helperText = view.context.getString(R.string.proxy_endpoint_remote_tip, remote)
            }
        }
        editText.doAfterTextChanged { text ->
            val typed = text?.toString()?.trim().orEmpty()
            if (typed.isEmpty()) {
                layout.error = view.context.getString(R.string.proxy_endpoint_empty_tip)
                return@doAfterTextChanged
            }
            layout.error = null
            putEndpoint(typed)
        }
        return view
    }

    private fun normalizeEndpoint(value: String?): String? = value?.trim()
        ?.removePrefix("https://")
        ?.removePrefix("http://")
        ?.trimEnd('/')
        ?.takeIf { it.isNotEmpty() }

    private fun putPreferRemoteEndpoint(value: Boolean) {
        prefs.edit().putBoolean(KEY_PREFER_REMOTE, value).apply()
    }

    private fun putEndpointRemote(value: String?) {
        prefs.edit().putString(KEY_ENDPOINT_REMOTE, normalizeEndpoint(value)).apply()
    }

    private suspend fun checkAndUpdate() {
        try {
            doCheckAndUpdate()
        } catch (e: Throwable) {
            // Never bother the user: the remote API may not exist yet
            Log.w(TAG, "Endpoint update skipped", e)
        }
    }

    private suspend fun doCheckAndUpdate() {
        fetchRemoteEndpoint()?.let { remote ->
            if (remote != endpointRemote) {
                Log.i(TAG, "Got remote endpoint from API: $remote")
                putEndpointRemote(remote)
            }
        }

        val remote = endpointRemote ?: return // no fallback delivered yet
        val primary = endpointPrimary
        if (remote == primary) {
            putPreferRemoteEndpoint(false)
            return
        }

        if (probe(primary)) {
            putPreferRemoteEndpoint(false)
            return
        }
        if (probe(remote)) {
            Log.i(TAG, "Primary endpoint $primary unreachable, switching to $remote")
            putPreferRemoteEndpoint(true)
        } else {
            // Both down: keep the user's own setting
            Log.w(TAG, "Both endpoints unreachable, keeping $primary")
            putPreferRemoteEndpoint(false)
        }
    }

    private fun fetchRemoteEndpoint(): String? {
        val request = Request.Builder()
            .url(ENDPOINT_API_URL)
            .header("Accept", "text/plain")
            .header("Cache-Control", "no-cache")
            .build()
        return try {
            client.newCall(request).execute().use { response ->
                if (!response.isSuccessful) {
                    Log.d(TAG, "Endpoint API returned HTTP ${response.code}")
                    return null
                }
                parseEndpointBody(response.body.string())
            }
        } catch (e: Throwable) {
            Log.d(TAG, "Endpoint API unreachable: ${e.message}")
            null
        }
    }

    // Accepts a bare domain or a URL, tolerating trailing noise: take the first
    // non-empty line and normalize it.
    private fun parseEndpointBody(body: String?): String? {
        val line = body?.lineSequence()
            ?.map { it.trim() }
            ?.firstOrNull { it.isNotEmpty() }
            ?: return null
        val domain = line.removePrefix("https://")
            .removePrefix("http://")
            .substringBefore('/')
            .trimEnd('.')
            .lowercase()
        return domain.takeIf { DOMAIN_PATTERN.matches(it) }
    }

    // Any HTTP/TLS answer counts as alive (even 403/500): we only care that the
    // host serves traffic, not what it says.
    private fun probe(domain: String): Boolean = try {
        val request = Request.Builder().url("https://$domain/").head().build()
        client.newCall(request).execute().use { true }
    } catch (_: Throwable) {
        false
    }
}
