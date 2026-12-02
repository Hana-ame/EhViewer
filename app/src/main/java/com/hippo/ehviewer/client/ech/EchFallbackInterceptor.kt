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
package com.hippo.ehviewer.client.ech

import android.util.Log
import com.hippo.ehviewer.BuildConfig
import java.io.IOException
import okhttp3.Interceptor
import okhttp3.OkHttpClient
import okhttp3.Response

/**
 * Application-wide fallback interceptor for `e-hentai.org` (Cloudflare ECH) and
 * `ehgt.org` (pinned IP + decoy SNI) traffic.
 *
 * Fallback chains:
 * - ECH hosts (`e-hentai.org` / `*.e-hentai.org` / `exhentai.org` / `*.exhentai.org`):
 *   1. Primary ECH (DoH Cloudflare IP + cached/live ECHConfigList).
 *   2. Retry ECH after adopting `EchRejectedException` retry configs (if present) or
 *      invalidating ECH + DNS caches.
 *   3. Plain/Proxy fallback client (standard TLS + `EhProxySelector` + system DNS) for
 *      VPN or HTTP/SOCKS proxy environments.
 *
 * - SNI camouflage hosts (`ehgt.org` / `*.ehgt.org`):
 *   1. Primary pinned IP (`62.112.8.152`) + decoy SNI.
 *   2. Retry with rotated decoy SNI + refreshed DoH fallback IPs.
 *   3. Plain/Proxy fallback client for VPN or HTTP/SOCKS proxy environments.
 */
class EchFallbackInterceptor(
    private val resolver: EchDohResolver,
    private val socketFactory: EchConscryptSocketFactory,
    private val plainFallbackClientProvider: () -> OkHttpClient,
) : Interceptor {

    @Throws(IOException::class)
    override fun intercept(chain: Interceptor.Chain): Response {
        val request = chain.request()
        val host = request.url.host
        val isEch = EchDohResolver.isEchHost(host)
        val isEhgt = EchDohResolver.isEhgtHost(host)

        if (!isEch && !isEhgt) {
            return chain.proceed(request)
        }

        // One-shot request bodies cannot be replayed on retry.
        val canRetry = request.body?.isOneShot() != true

        // Attempt 1: Primary circumvention path.
        val firstErr = try {
            return chain.proceed(request)
        } catch (e: IOException) {
            logDebug("Primary ${if (isEch) "ECH" else "SNI"} failed for ${request.url}: ${e.message}")
            if (!canRetry || chain.call().isCanceled()) throw e
            e
        }

        if (isEch) {
            val retryConfigs = extractEchRetryConfigs(firstErr)
            if (retryConfigs != null && retryConfigs.isNotEmpty()) {
                logDebug("Adopted ECH retry configs (${retryConfigs.size}B) for $host")
                resolver.updateEchConfig(retryConfigs)
            } else {
                resolver.invalidateEchCache()
                resolver.invalidateDnsCache(host)
            }
        } else {
            socketFactory.rotateDecoy(host)
            resolver.invalidateDnsCache(host)
        }

        // Attempt 2: Retry with refreshed ECH config or rotated decoy SNI.
        val secondErr = try {
            return chain.proceed(request)
        } catch (e: IOException) {
            logDebug("Retry ${if (isEch) "ECH" else "SNI"} failed for ${request.url}: ${e.message}")
            if (chain.call().isCanceled()) throw e
            e
        }

        // Attempt 3: Plain/Proxy fallback (helps if user has a working VPN or HTTP/SOCKS proxy).
        return try {
            logDebug("Falling back to plain/proxy client for ${request.url}")
            plainFallbackClientProvider().newCall(request).execute()
        } catch (_: Throwable) {
            throw secondErr
        }
    }

    private fun logDebug(msg: String) {
        if (BuildConfig.DEBUG) {
            Log.d(TAG, msg)
        }
    }

    companion object {
        private const val TAG = "EchFallbackInterceptor"

        fun extractEchRetryConfigs(throwable: Throwable): ByteArray? {
            var cur: Throwable? = throwable
            while (cur != null) {
                if (cur.javaClass.name == "org.conscrypt.EchRejectedException") {
                    for (methodName in listOf("getRetryConfigs", "getEchRetryConfigList", "getRetryConfigList")) {
                        val result = runCatching {
                            cur.javaClass.getMethod(methodName).invoke(cur) as? ByteArray
                        }.getOrNull()
                        if (result != null && result.isNotEmpty()) {
                            return result
                        }
                    }
                }
                cur = cur.cause
            }
            return null
        }
    }
}
