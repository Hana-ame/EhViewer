/*
 * Copyright 2026 Hana-ame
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
package com.hippo.ehviewer.client.ech

import android.content.Context
import android.util.Base64
import android.util.Log
import com.hippo.ehviewer.BuildConfig
import com.hippo.ehviewer.EhApplication
import com.hippo.ehviewer.Settings
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.time.Duration
import java.util.concurrent.ConcurrentHashMap
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject

/**
 * DoH resolver for ECHConfigList (DNS HTTPS / Type 65) and A records,
 * with multi-endpoint polling, SharedPreferences persistence, and
 * Cloudflare Anycast IP fallback.
 */
internal object EchDoh {
    private const val TAG = "EchDoh"
    private const val PREF_NAME = "ech_cache"
    private const val KEY_LAST_ECH_BASE64 = "last_ech_config_base64"

    private const val ECH_CACHE_TTL_MS = 30L * 60L * 1000L // 30 minutes
    private const val A_CACHE_TTL_MS = 60L * 1000L // 60 seconds

    // Cloudflare hosts share the cloudflare-ech.com ECH public key.
    private const val CLOUDFLARE_ECH_DOMAIN = "cloudflare-ech.com"

    // Optional static fallback ECHConfigList (Base64 from `dig +short HTTPS cloudflare-ech.com`).
    // Even if expired, Cloudflare responds with fresh retry configs on ECH_REJECTED.
    private const val STATIC_FALLBACK_ECH_BASE64 = ""

    private val DOH_BOOTSTRAP_IPS = mapOf(
        "doh.pub" to listOf("1.12.12.12", "120.53.53.53"),
        "dns.alidns.com" to listOf("223.5.5.5", "223.6.6.6"),
    )

    // Domestic-reachable JSON DoH endpoints (order = priority).
    private val DOH_ENDPOINTS = listOf(
        "https://223.5.5.5/resolve",
        "https://doh.pub/resolve",
    )

    // Curated Cloudflare Anycast IPs used when DoH A lookup fails or on ECH_REJECTED retry.
    val CLOUDFLARE_FALLBACK_IPS: List<InetAddress> by lazy {
        listOf(
            "104.16.132.229",
            "104.16.133.229",
            "162.159.135.42",
            "162.159.136.42",
        ).mapNotNull { ip ->
            runCatching { InetAddress.getByName(ip) }.getOrNull()
        }
    }

    private data class CacheEntry<T>(val value: T, val expiresAt: Long)

    @Volatile
    private var echCache: CacheEntry<ByteArray>? = null
    private val aCache = ConcurrentHashMap<String, CacheEntry<List<InetAddress>>>()

    private val prefs by lazy {
        EhApplication.application.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
    }

    private val dohClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .dns(
                object : Dns {
                    override fun lookup(hostname: String): List<InetAddress> {
                        val bootstrap = DOH_BOOTSTRAP_IPS[hostname.lowercase()]
                        if (bootstrap != null) {
                            return bootstrap.map { InetAddress.getByName(it) }
                        }
                        return Dns.SYSTEM.lookup(hostname)
                    }
                },
            )
            .connectTimeout(Duration.ofSeconds(5))
            .readTimeout(Duration.ofSeconds(8))
            .callTimeout(Duration.ofSeconds(10))
            .retryOnConnectionFailure(false)
            .build()
    }

    fun getEchConfig(host: String, forceRefresh: Boolean = false): ByteArray? {
        val now = System.currentTimeMillis()
        if (!forceRefresh) {
            echCache?.takeIf { it.expiresAt > now }?.let { return it.value }
        }

        // 1. Live DoH HTTPS (Type 65) query: try cloudflare-ech.com first, then target host.
        val queried = queryEchFromDoh(CLOUDFLARE_ECH_DOMAIN)
            ?: queryEchFromDoh(host)
            ?: queryEchFromProxyFallback()

        if (queried != null && queried.isNotEmpty()) {
            updateEchConfig(queried)
            return queried
        }

        // 2. Persisted last-known-good ECHConfigList from previous successful run.
        loadPersistedEchConfig()?.let { persisted ->
            logDebug("Using persisted fallback ECH config (${persisted.size} bytes)")
            echCache = CacheEntry(persisted, now + 5L * 60L * 1000L)
            return persisted
        }

        // 3. Optional compiled-in static fallback ECHConfigList.
        if (STATIC_FALLBACK_ECH_BASE64.isNotBlank()) {
            runCatching { Base64.decode(STATIC_FALLBACK_ECH_BASE64, Base64.DEFAULT) }
                .getOrNull()
                ?.takeIf { it.isNotEmpty() }
                ?.let { staticCfg ->
                    logDebug("Using static fallback ECH config (${staticCfg.size} bytes)")
                    return staticCfg
                }
        }

        return null
    }

    fun updateEchConfig(configBytes: ByteArray) {
        if (configBytes.isEmpty()) return
        echCache = CacheEntry(configBytes, System.currentTimeMillis() + ECH_CACHE_TTL_MS)
        val encoded = Base64.encodeToString(configBytes, Base64.NO_WRAP)
        prefs.edit().putString(KEY_LAST_ECH_BASE64, encoded).apply()
        logDebug("Cached ECH config (${configBytes.size} bytes)")
    }

    fun invalidateEchCache() {
        echCache = null
    }

    fun fetchA(host: String, useFallbackOnly: Boolean = false): List<InetAddress> {
        if (useFallbackOnly) {
            return CLOUDFLARE_FALLBACK_IPS
        }
        val now = System.currentTimeMillis()
        aCache[host]?.takeIf { it.expiresAt > now }?.let { return it.value }

        for (endpoint in DOH_ENDPOINTS) {
            val ips = queryAFromEndpoint(endpoint, host)
            if (ips.isNotEmpty()) {
                aCache[host] = CacheEntry(ips, now + A_CACHE_TTL_MS)
                logDebug("DoH A OK $host -> ${ips.joinToString { it.hostAddress.orEmpty() }}")
                return ips
            }
        }

        logDebug("DoH A failed for $host, falling back to Cloudflare Anycast IPs")
        return CLOUDFLARE_FALLBACK_IPS
    }

    private fun queryEchFromDoh(domain: String): ByteArray? {
        for (endpoint in DOH_ENDPOINTS) {
            val url = "$endpoint?name=$domain&type=HTTPS"
            val req = Request.Builder()
                .url(url)
                .header("Accept", "application/dns-json")
                .build()
            val bytes = runCatching {
                dohClient.newCall(req).execute().use { resp ->
                    if (!resp.isSuccessful) return@use null
                    parseEchFromDnsJson(resp.body.string())
                }
            }.onFailure {
                logDebug("DoH HTTPS failed ($endpoint, $domain): ${it.message}")
            }.getOrNull()

            if (bytes != null && bytes.isNotEmpty()) {
                logDebug("DoH ECH OK ($endpoint, $domain): ${bytes.size} bytes")
                return bytes
            }
        }
        return null
    }

    /**
     * Optional fallback: if the user's reverse proxy exposes `/ech-config` returning
     * plain-text Base64 ECHConfigList, fetch it here when public DoH is unavailable.
     */
    private fun queryEchFromProxyFallback(): ByteArray? {
        val proxyHost = Settings.proxyEndpoint
        if (proxyHost.isBlank()) return null
        val req = Request.Builder()
            .url("https://$proxyHost/ech-config")
            .header("Accept", "text/plain")
            .build()
        return runCatching {
            dohClient.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return@use null
                val raw = resp.body.string().trim()
                if (raw.isEmpty() || raw.startsWith("<")) return@use null
                Base64.decode(raw, Base64.DEFAULT).takeIf { it.isNotEmpty() }
            }
        }.getOrNull()
    }

    private fun queryAFromEndpoint(endpoint: String, host: String): List<InetAddress> {
        val req = Request.Builder()
            .url("$endpoint?name=$host&type=A")
            .header("Accept", "application/dns-json")
            .build()
        return runCatching {
            dohClient.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return@use emptyList()
                val json = JSONObject(resp.body.string())
                val answers = json.optJSONArray("Answer") ?: return@use emptyList()
                val result = ArrayList<InetAddress>()
                for (i in 0 until answers.length()) {
                    val obj = answers.optJSONObject(i) ?: continue
                    if (obj.optInt("type") != 1) continue // A record
                    val ip = obj.optString("data").trim()
                    if (ip.isNotEmpty()) {
                        runCatching { InetAddress.getByName(ip) }.getOrNull()?.let { result.add(it) }
                    }
                }
                result
            }
        }.getOrDefault(emptyList())
    }

    private fun parseEchFromDnsJson(body: String): ByteArray? {
        val json = runCatching { JSONObject(body) }.getOrNull() ?: return null
        val answers = json.optJSONArray("Answer") ?: return null
        for (i in 0 until answers.length()) {
            val obj = answers.optJSONObject(i) ?: continue
            if (obj.optInt("type") != 65) continue // HTTPS RR
            val data = obj.optString("data").trim()
            if (data.isEmpty()) continue

            // Case 1: presentation format containing `ech=<base64>`
            extractEchFromPresentation(data)?.let { return it }

            // Case 2: RFC 3597 unknown-RR wire format `\# <len> <hex...>`
            if (data.startsWith("\\#")) {
                extractEchFromWireHex(data)?.let { return it }
            }
        }
        return null
    }

    private fun extractEchFromPresentation(data: String): ByteArray? {
        val idx = data.indexOf("ech=")
        if (idx < 0) return null
        val start = idx + 4
        val end = data.indexOfAny(charArrayOf(' ', '\t', '"'), start).let {
            if (it < 0) data.length else it
        }
        val b64 = data.substring(start, end).trim('"')
        if (b64.isEmpty()) return null
        return runCatching { Base64.decode(b64, Base64.DEFAULT) }
            .getOrNull()
            ?.takeIf { it.isNotEmpty() }
    }

    private fun extractEchFromWireHex(data: String): ByteArray? {
        val tokens = data.split(Regex("\\s+")).drop(2) // drop `\#` and length
        val hex = tokens.joinToString("")
        if (hex.length < 6 || hex.length % 2 != 0) return null
        val wire = ByteArrayOutputStream(hex.length / 2)
        for (i in hex.indices step 2) {
            val b = hex.substring(i, i + 2).toIntOrNull(16) ?: return null
            wire.write(b)
        }
        val bytes = wire.toByteArray()
        // HTTPS RR wire: 2-byte SvcPriority + TargetName (DNS labels ending in 0x00) + SvcParams
        var pos = 2
        while (pos < bytes.size) {
            val labelLen = bytes[pos].toInt() and 0xFF
            pos++
            if (labelLen == 0) break
            pos += labelLen
        }
        while (pos + 4 <= bytes.size) {
            val key = ((bytes[pos].toInt() and 0xFF) shl 8) or (bytes[pos + 1].toInt() and 0xFF)
            val len = ((bytes[pos + 2].toInt() and 0xFF) shl 8) or (bytes[pos + 3].toInt() and 0xFF)
            pos += 4
            if (pos + len > bytes.size) break
            if (key == 5 && len > 0) { // SvcParamKey 5 = ech
                return bytes.copyOfRange(pos, pos + len)
            }
            pos += len
        }
        return null
    }

    private fun loadPersistedEchConfig(): ByteArray? {
        val b64 = prefs.getString(KEY_LAST_ECH_BASE64, null) ?: return null
        return runCatching { Base64.decode(b64, Base64.DEFAULT) }
            .getOrNull()
            ?.takeIf { it.isNotEmpty() }
    }

    private fun logDebug(msg: String) {
        if (BuildConfig.DEBUG) {
            Log.d(TAG, msg)
        }
    }
}
