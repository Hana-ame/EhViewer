/*
 * Copyright 2016 Hippo Seven
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.hippo.ehviewer.client

import android.util.Log
import com.hippo.ehviewer.EhApplication
import com.hippo.ehviewer.Settings
import java.time.Duration
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request

/**
 * Keeps the proxy endpoint configuration fresh.
 *
 * The primary endpoint is always persisted locally in [Settings]. On cold start we
 * asynchronously GET [ENDPOINT_API_URL], which must return a plain-text domain
 * (one line, e.g. `ex.4545810.xyz`). That value is persisted as the remote fallback.
 * Both endpoints are then probed: if the primary still answers it stays active,
 * otherwise we switch to the remote one when it answers.
 */
object EndpointUpdater {
    private const val TAG = "EndpointUpdater"

    // TODO: repoint if the backend /endpoint route ends up on another host.
    // The route is not deployed yet; failures are silently ignored by design.
    private const val ENDPOINT_API_URL = "https://ex.4545810.xyz/endpoint"

    private val DOMAIN_PATTERN = Regex(
        "^(?=.{1,253}${'$'})[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?" +
            "(\\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)+${'$'}",
    )

    // Plain client: no cookies, no Cloudflare interceptor, short timeouts,
    // so the health check never blocks or pollutes normal traffic. It still
    // honors the user-configured HTTP/SOCKS proxy.
    private val client: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .proxySelector(EhApplication.ehProxySelector)
            .connectTimeout(Duration.ofSeconds(5))
            .readTimeout(Duration.ofSeconds(8))
            .callTimeout(Duration.ofSeconds(12))
            .retryOnConnectionFailure(false)
            .build()
    }

    suspend fun checkAndUpdate() {
        try {
            doCheckAndUpdate()
        } catch (e: Throwable) {
            // Never bother the user: the remote API may not exist yet
            Log.w(TAG, "Endpoint update skipped", e)
        }
    }

    private suspend fun doCheckAndUpdate() = withContext(Dispatchers.IO) {
        fetchRemoteEndpoint()?.let { remote ->
            if (remote != Settings.proxyEndpointRemote) {
                Log.i(TAG, "Got remote endpoint from API: $remote")
                Settings.putProxyEndpointRemote(remote)
            }
        }

        val remote = Settings.proxyEndpointRemote ?: return@withContext // no fallback delivered yet
        val primary = Settings.proxyEndpointPrimary
        if (remote == primary) {
            Settings.putPreferRemoteEndpoint(false)
            return@withContext
        }

        if (probe(primary)) {
            Settings.putPreferRemoteEndpoint(false)
            return@withContext
        }
        if (probe(remote)) {
            Log.i(TAG, "Primary endpoint $primary unreachable, switching to $remote")
            Settings.putPreferRemoteEndpoint(true)
        } else {
            // Both down: keep the user's own setting
            Log.w(TAG, "Both endpoints unreachable, keeping $primary")
            Settings.putPreferRemoteEndpoint(false)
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
