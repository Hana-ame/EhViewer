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

import android.content.Context
import android.util.Base64
import android.util.Log
import com.hippo.ehviewer.BuildConfig
import com.hippo.ehviewer.EhApplication
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.Inet4Address
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import okhttp3.Dns
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject

/**
 * Unified DNS-over-HTTPS and ECHConfigList resolver backed by `https://4545810.xyz/doh`,
 * falling back directly to system DNS ([Dns.SYSTEM]) if DoH fails.
 *
 * Two host families are handled explicitly:
 *
 * 1. `e-hentai.org` / `*.e-hentai.org` / `exhentai.org` / `*.exhentai.org` (Cloudflare ECH):
 *    - Resolves `cloudflare-ech.com` (then target host) via `4545810.xyz/doh`, filtering
 *      answers through [CloudflareRanges] so poisoned answers cannot slip in.
 *    - Falls back directly to [Dns.SYSTEM] if DoH fails.
 *    - Fetches ECHConfigList (HTTPS / Type 65 RR) from `4545810.xyz/doh` with
 *      SharedPreferences persistence for offline/transient recovery.
 *
 * 2. `ehgt.org` / `*.ehgt.org` (Pinned IP direct + SNI camouflage):
 *    - Always puts known-good pinned IP (`62.112.8.152`) first so connections do not
 *      randomly hit reset-prone A records.
 *    - Appends live A records from `4545810.xyz/doh`, or IPv4 [Dns.SYSTEM] answers if
 *      DoH fails, behind the pinned seed.
 */
class EchDohResolver(
    private val bootstrap: OkHttpClient,
    private val primaryUrl: HttpUrl = DEFAULT_PRIMARY.toHttpUrl(),
) : Dns {

    private class Entry(val value: List<InetAddress>, val expiresAt: Long)

    private class CachedEchConfig(val bytes: ByteArray, val expiresAt: Long)

    private val cache = ConcurrentHashMap<String, Entry>()

    @Volatile
    private var echConfig: CachedEchConfig? = null

    private val prefs by lazy {
        EhApplication.application.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
    }

    @Throws(IOException::class)
    override fun lookup(hostname: String): List<InetAddress> {
        val h = normalizeHost(hostname)
        if (h.isEmpty()) return Dns.SYSTEM.lookup(hostname)

        return when {
            isEchHost(h) -> lookupEchHost(h)
            isEhgtHost(h) -> lookupEhgtHost(h)
            else -> Dns.SYSTEM.lookup(hostname)
        }
    }

    /**
     * Resolves Cloudflare ECH entry addresses for `e-hentai.org` / `exhentai.org` families
     * via `4545810.xyz/doh`, falling back directly to [Dns.SYSTEM] on failure.
     */
    private fun lookupEchHost(hostname: String): List<InetAddress> {
        val now = System.currentTimeMillis()
        cache[hostname]?.takeIf { it.expiresAt > now }?.let { return it.value }

        val result = LinkedHashSet<InetAddress>()

        // 1. Live DoH A records for cloudflare-ech.com (primary ECH anycast entry).
        queryAddresses(ECH_CONFIG_HOST, "A")
            .filter { CloudflareRanges.isCloudflare(it) }
            .forEach { result.add(it) }

        // 2. Live DoH A records for the target hostname if cloudflare-ech.com returned nothing.
        if (result.isEmpty()) {
            queryAddresses(hostname, "A")
                .filter { CloudflareRanges.isCloudflare(it) }
                .forEach { result.add(it) }
        }

        val resolved = result.toList()
        if (resolved.isNotEmpty()) {
            cache[hostname] = Entry(resolved, now + DNS_TTL_MS)
            logDebug("ECH DNS $hostname -> ${resolved.joinToString { it.hostAddress.orEmpty() }}")
            return resolved
        }

        // 3. DoH failed: fall back directly to system DNS.
        logDebug("ECH DoH failed for $hostname; falling back to system DNS")
        return Dns.SYSTEM.lookup(hostname)
    }

    /**
     * Resolves `ehgt.org` / `*.ehgt.org` with pinned direct IP first, followed by DoH A records
     * (or IPv4 system DNS if DoH fails).
     */
    private fun lookupEhgtHost(hostname: String): List<InetAddress> {
        val now = System.currentTimeMillis()
        cache[hostname]?.takeIf { it.expiresAt > now }?.let { return it.value }

        val result = LinkedHashSet<InetAddress>()

        // 1. Pinned known-good IP always goes first to avoid reset-prone A records.
        EHGT_PINNED_IPS.forEach { result.add(it) }

        // 2. Append live DoH IPv4 A records as fallback if the pinned IP ever retires.
        val queried = queryAddresses(hostname, "A").ifEmpty {
            if (hostname != EHGT_ROOT_HOST) queryAddresses(EHGT_ROOT_HOST, "A") else emptyList()
        }
        queried.forEach { result.add(it) }

        // 3. If DoH failed, fall back to IPv4 system DNS behind the pinned IP.
        if (queried.isEmpty()) {
            runCatching { Dns.SYSTEM.lookup(hostname) }
                .getOrDefault(emptyList())
                .filterIsInstance<Inet4Address>()
                .forEach { result.add(it) }
        }

        val resolved = result.toList()
        if (resolved.isNotEmpty()) {
            cache[hostname] = Entry(resolved, now + DNS_TTL_MS)
            logDebug("EHGT DNS $hostname -> ${resolved.joinToString { it.hostAddress.orEmpty() }}")
            return resolved
        }

        return Dns.SYSTEM.lookup(hostname)
    }

    /**
     * Returns the ECHConfigList to hand to Conscrypt, or null when unavailable.
     *
     * Fallback chain:
     *  1. In-memory TTL cache (unless [forceRefresh] is true)
     *  2. Live DoH Type 65 (HTTPS RR) from `4545810.xyz/doh` for `cloudflare-ech.com`, then [host]
     *  3. Persisted last-known-good ECHConfigList in SharedPreferences
     */
    fun echConfigList(host: String = ECH_CONFIG_HOST, forceRefresh: Boolean = false): ByteArray? {
        val now = System.currentTimeMillis()
        if (!forceRefresh) {
            echConfig?.takeIf { it.expiresAt > now }?.let { return it.bytes }
        }

        val queried = queryEchConfig(ECH_CONFIG_HOST)
            ?: (if (normalizeHost(host) != ECH_CONFIG_HOST) queryEchConfig(host) else null)

        if (queried != null && queried.isNotEmpty()) {
            updateEchConfig(queried)
            return queried
        }

        loadPersistedEchConfig()?.let { persisted ->
            logDebug("Using persisted fallback ECH config (${persisted.size}B)")
            echConfig = CachedEchConfig(persisted, now + PERSISTED_ECH_TTL_MS)
            return persisted
        }

        return null
    }

    fun updateEchConfig(bytes: ByteArray) {
        if (bytes.isEmpty()) return
        echConfig = CachedEchConfig(bytes, System.currentTimeMillis() + ECH_TTL_MS)
        runCatching {
            val encoded = Base64.encodeToString(bytes, Base64.NO_WRAP)
            prefs.edit().putString(KEY_LAST_ECH_BASE64, encoded).apply()
        }
        logDebug("Cached ECH config (${bytes.size}B)")
    }

    fun invalidateEchCache() {
        echConfig = null
    }

    fun invalidateDnsCache(hostname: String) {
        val h = normalizeHost(hostname)
        if (h.isNotEmpty()) {
            cache.remove(h)
        }
    }

    private fun queryAddresses(host: String, type: String): List<InetAddress> = try {
        val json = dohQuery(host, type) ?: return emptyList()
        val answers = json.optJSONArray("Answer") ?: return emptyList()
        val expectedType = typeNumerically(type)
        (0 until answers.length()).mapNotNull { i ->
            val answer = answers.optJSONObject(i) ?: return@mapNotNull null
            if (answer.optString("type") != expectedType) return@mapNotNull null
            val data = answer.optString("data").trim()
            if (data.isEmpty()) return@mapNotNull null
            runCatching { InetAddress.getByName(data) }.getOrNull()
        }
    } catch (_: Throwable) {
        emptyList()
    }

    private fun queryEchConfig(domain: String): ByteArray? = try {
        val json = dohQuery(domain, "HTTPS") ?: return null
        val parsed = parseEchFromJson(json)
        if (parsed != null && parsed.isNotEmpty()) {
            logDebug("DoH ECH OK ($primaryUrl, $domain): ${parsed.size}B")
            parsed
        } else {
            null
        }
    } catch (_: Throwable) {
        null
    }

    private fun parseEchFromJson(json: JSONObject): ByteArray? {
        val answers = json.optJSONArray("Answer") ?: return null
        for (i in 0 until answers.length()) {
            val answer = answers.optJSONObject(i) ?: continue
            val type = answer.optInt("type", -1)
            if (type != -1 && type != 65) continue
            val data = answer.optString("data").trim()
            if (data.isEmpty()) continue

            // Case 1: presentation format containing `ech=<base64>` or `ech="<base64>"`.
            ECH_PARAM.find(data)?.let { match ->
                base64Decode(match.groupValues[1])?.takeIf { it.isNotEmpty() }?.let { return it }
            }

            // Case 2: RFC 3597 unknown-RR wire hex format `\# <len> <hex...>`.
            if (data.startsWith("\\#")) {
                extractEchFromWireHex(data)?.takeIf { it.isNotEmpty() }?.let { return it }
            }
        }
        return null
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
        // HTTPS RR wire: 2-byte SvcPriority + TargetName (DNS labels ending in 0x00) + SvcParams.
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

    private fun dohQuery(name: String, type: String): JSONObject? {
        val url = primaryUrl.newBuilder()
            .addQueryParameter("name", name)
            .addQueryParameter("type", type)
            .build()
        val request = Request.Builder()
            .url(url)
            .header("Accept", "application/dns-json")
            .build()
        val body = runCatching {
            bootstrap.newCall(request).execute().use { response ->
                if (!response.isSuccessful) return@use null
                response.body.string()
            }
        }.onFailure {
            logDebug("DoH failed ($primaryUrl, $name/$type): ${it.message}")
        }.getOrNull() ?: return null
        val json = runCatching { JSONObject(body) }.getOrNull() ?: return null
        return if (json.optInt("Status", -1) == 0) json else null
    }

    private fun loadPersistedEchConfig(): ByteArray? = runCatching {
        val b64 = prefs.getString(KEY_LAST_ECH_BASE64, null) ?: return null
        base64Decode(b64)?.takeIf { it.isNotEmpty() }
    }.getOrNull()

    private fun typeNumerically(type: String): String = when (type) {
        "A" -> "1"
        "AAAA" -> "28"
        else -> type
    }

    private fun base64Decode(value: String): ByteArray? = runCatching {
        Base64.decode(value, Base64.DEFAULT)
    }.getOrNull()

    private fun logDebug(msg: String) {
        if (BuildConfig.DEBUG) {
            Log.d(TAG, msg)
        }
    }

    companion object {
        private const val TAG = "EchDohResolver"
        private const val PREF_NAME = "ech_cache"
        private const val KEY_LAST_ECH_BASE64 = "last_ech_config_base64"

        const val ECH_CONFIG_HOST = "cloudflare-ech.com"
        private const val EHGT_ROOT_HOST = "ehgt.org"

        const val DEFAULT_PRIMARY = "https://4545810.xyz/doh"

        // Known-good pinned IP for ehgt.org direct connection with SNI camouflage.
        val EHGT_PINNED_IPS: List<InetAddress> by lazy {
            listOf("62.112.8.152")
                .mapNotNull { runCatching { InetAddress.getByName(it) }.getOrNull() }
        }

        private const val DNS_TTL_MS = 5 * 60 * 1000L
        private const val ECH_TTL_MS = 30 * 60 * 1000L
        private const val PERSISTED_ECH_TTL_MS = 5 * 60 * 1000L

        private val ECH_PARAM = Regex("ech=\"?([A-Za-z0-9+/=]+)")

        fun normalizeHost(hostname: String): String = hostname.lowercase().trimEnd('.')

        /** Hosts reached via Cloudflare ECH (`e-hentai.org` and `exhentai.org` families). */
        fun isEchHost(hostname: String): Boolean {
            val h = normalizeHost(hostname)
            return h == "e-hentai.org" ||
                h.endsWith(".e-hentai.org") ||
                h == "exhentai.org" ||
                h.endsWith(".exhentai.org")
        }

        /** Hosts reached via pinned IP direct connection + SNI camouflage (`ehgt.org` family). */
        fun isEhgtHost(hostname: String): Boolean {
            val h = normalizeHost(hostname)
            return h == "ehgt.org" || h.endsWith(".ehgt.org")
        }

        /** Hosts that use decoy SNI camouflage (`ehgt.org` and GitHub raw hosts). */
        fun isSniCamouflageHost(hostname: String): Boolean {
            val h = normalizeHost(hostname)
            return isEhgtHost(h) ||
                h == "githubusercontent.com" ||
                h.endsWith(".githubusercontent.com")
        }
    }
}
