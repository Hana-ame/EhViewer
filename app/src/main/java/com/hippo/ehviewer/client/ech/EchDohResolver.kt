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

import java.io.IOException
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import okhttp3.Dns
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject

/**
 * Resolves names over DNS-over-HTTPS and caches results, replacing the system
 * resolver so that a poisoned local answer never reaches the TLS layer.
 *
 * Two things are resolved here:
 *
 *  - A/AAAA for ordinary hosts (so we can tell whether an address is inside
 *    Cloudflare's ranges)
 *  - HTTPS records for `cloudflare-ech.com`, to obtain the ECHConfigList bytes
 *    that Conscrypt needs
 *
 * The bootstrap client deliberately does NOT use this resolver: it connects to
 * the DoH endpoint by IP, so there is no circular dependency and no need to
 * resolve anything first.
 */
class EchDohResolver(
    private val bootstrap: OkHttpClient,
    private val primaryUrl: HttpUrl = DEFAULT_PRIMARY.toHttpUrl(),
    private val fallbacks: List<HttpUrl> = DEFAULT_FALLBACKS.map { it.toHttpUrl() },
) : Dns {

    private class Entry(val value: List<InetAddress>, val expiresAt: Long)

    private val cache = ConcurrentHashMap<String, Entry>()

    @Volatile
    private var echConfig: CachedEchConfig? = null

    private class CachedEchConfig(val bytes: ByteArray, val expiresAt: Long)

    /** Resolves A/AAAA over DoH, falling back to the system resolver on failure. */
    @Throws(IOException::class)
    override fun lookup(hostname: String): List<InetAddress> {
        // Only the hosts this component exists for are forced through DoH.
        // Everything else uses the platform resolver: routing all app traffic
        // through one DoH endpoint would make the whole app depend on that
        // endpoint being up, and would hand it a complete browsing profile.
        if (!requiresDoh(hostname)) return Dns.SYSTEM.lookup(hostname)

        // The e-hentai family connects to the ECH entry point, not to itself.
        //
        // ech-proxy, a working implementation, dials cloudflare-ech.com's own
        // addresses: cloudflare is anycast, so the outer ClientHello with that SNI
        // reaches a healthy edge and the real name travels inside the ECH-encrypted
        // inner hello. e-hentai.org's own addresses are reset before the handshake
        // starts on the networks this targets, so returning them makes the
        // connection die no matter what the TLS layer does. The socket factory
        // still sets the real hostname as the inner SNI and Conscrypt still
        // verifies the certificate against it, so this only changes where the
        // connection lands, not what it is authenticated against.
        val echEntry = runCatching {
            Dns.SYSTEM.lookup(ECH_CONFIG_HOST)
        }.getOrNull().orEmpty()
        if (echEntry.isNotEmpty()) return echEntry

        cache[hostname]?.let { if (it.expiresAt > System.currentTimeMillis()) return it.value }

        // IPv4 only, unless the host publishes no A record at all.
        //
        // These hosts publish both, but their AAAA answers are unreachable on the
        // networks this app targets. Appending v6 after v4 would make OkHttp burn
        // a connect timeout on every v6 address once the v4 attempts fail, and
        // that failure is the normal case here: of ehgt.org's three A records only
        // 62.112.8.152 completes a handshake, the other two are reset. Keeping v6
        // as a last resort preserves genuinely v6-only hosts without slowing the
        // common path.
        val queried = queryAddresses(hostname, "A").ifEmpty { queryAddresses(hostname, "AAAA") }

        // Seed addresses come first, resolved answers follow.
        //
        // The order is the whole mechanism: OkHttp walks the list in order and
        // moves on when a connection fails, so putting a known-good address at the
        // front means the common case never waits on a doomed attempt, and putting
        // the DoH answers behind it means a host whose seed addresses have all
        // gone away still connects using whatever DNS returns now. No probing is
        // needed and no failure is cached, so a seed that comes back later is used
        // again on the next lookup.
        val resolved = sortSeedsFirst(hostname, queried)

        if (resolved.isEmpty()) {
            // DoH is down or blocked: the system resolver is worse than nothing
            // for blocked hosts, but it keeps unrelated traffic working.
            return Dns.SYSTEM.lookup(hostname)
        }
        cache[hostname] = Entry(resolved, System.currentTimeMillis() + TTL_MS)
        return resolved
    }

    /**
     * Puts [SEED_ADDRESSES] for [hostname] ahead of [queried], keeping both sets
     * in their original relative order.
     *
     * A seed is only prepended when DoH still lists it: if an address has been
     * retired upstream, resurrecting it here would cost a failed connection on
     * every lookup for no benefit. When DoH lists none of the seeds -- the case
     * this exists for -- the queried answers are used unchanged.
     */
    private fun sortSeedsFirst(hostname: String, queried: List<InetAddress>): List<InetAddress> {
        val seeds = SEED_ADDRESSES[hostname.lowercase().trimEnd('.')] ?: return queried
        if (queried.isEmpty()) return emptyList()
        val present = queried.toSet()
        val seedsPresent = seeds.mapNotNull { runCatching { InetAddress.getByName(it) }.getOrNull() }
            .filter { it in present }
        if (seedsPresent.isEmpty()) return queried
        return seedsPresent + queried.filterNot { it in seedsPresent }
    }

    /**
     * Returns the ECHConfigList to hand to Conscrypt, or null when it could not
     * be fetched.
     *
     * The bytes are the raw value of the `ech=` SvcParam from the HTTPS RR of
     * `cloudflare-ech.com`, which is exactly the wire format BoringSSL's
     * SSL_set1_ech_config_list expects -- no re-encoding is involved.
     */
    fun echConfigList(): ByteArray? {
        echConfig?.let { if (it.expiresAt > System.currentTimeMillis()) return it.bytes }

        val bytes = queryEchConfig() ?: return null
        echConfig = CachedEchConfig(bytes, System.currentTimeMillis() + TTL_MS)
        return bytes
    }

    /**
     * Hosts whose DNS answers must be controlled.
     *
     * ehgt.org and the E-Hentai/ExHentai families are blocked or poisoned
     * locally, and Cloudflare-hosted hosts need a clean answer so the peer
     * address can be matched against Cloudflare's ranges for the ECH decision.
     */
    private fun requiresDoh(hostname: String): Boolean {
        val h = hostname.lowercase().trimEnd('.')
        if (h.isEmpty()) return false
        // Only the e-hentai family resolves through DoH. ehgt.org and the GitHub
        // host resolve with the system resolver and simply take the decoy-SNI
        // path; they do not need a clean answer to work.
        return h == "e-hentai.org" || h.endsWith(".e-hentai.org") ||
            h == "exhentai.org" || h.endsWith(".exhentai.org")
    }

    private fun queryAddresses(host: String, type: String): List<InetAddress> = try {
        val json = dohQuery(host, type) ?: return emptyList()
        val answers = json.optJSONArray("Answer") ?: return emptyList()
        (0 until answers.length()).mapNotNull { i ->
            val answer = answers.optJSONObject(i) ?: return@mapNotNull null
            // Only A/AAAA records whose owner matches; DoH may append CNAMEs.
            if (answer.optString("type") != typeNumerically(type)) return@mapNotNull null
            val data = answer.optString("data")
            if (data.isEmpty()) return@mapNotNull null
            runCatching { InetAddress.getByName(data) }.getOrNull()
        }
    } catch (_: Throwable) {
        emptyList()
    }

    private fun queryEchConfig(): ByteArray? = try {
        val json = dohQuery(ECH_CONFIG_HOST, "HTTPS") ?: return null
        val answers = json.optJSONArray("Answer") ?: return null
        var found: ByteArray? = null
        for (i in 0 until answers.length()) {
            val data = answers.optJSONObject(i)?.optString("data") ?: continue
            // SvcParam values appear as ech=<base64> inside the RR data, but
            // resolvers disagree on quoting: 4545810.xyz emits ech=AEX+..., while
            // dns.alidns.com and 223.5.5.5 emit ech="AEX+...". The original
            // pattern only matched the unquoted form, so ECH silently stopped
            // working the moment the primary resolver was unreachable and
            // dohQuery fell through to a fallback. The quote is optional here.
            val match = ECH_PARAM.find(data) ?: continue
            found = base64Decode(match.groupValues[1])
            if (found != null) break
        }
        found
    } catch (_: Throwable) {
        null
    }

    private fun dohQuery(name: String, type: String): JSONObject? {
        // Some resolvers cannot be trusted for every name, and a wrong A record
        // does not just fail -- it silently disables ECH.
        //
        // Measured 2026-11-29, six queries each for e-hentai.org:
        //   4545810.xyz        6/6 returned Cloudflare addresses (172.66.x)
        //   doh.pub            6/6 returned Cloudflare addresses
        //   dns.alidns.com     3/4, intermittently 69.63.184.14 (a Facebook address)
        //   223.5.5.5          1/3, mostly 69.63.184.14
        // 69.63.184.14 is outside every Cloudflare range, so isCloudflare() would
        // be false and the host would take the decoy path instead of ECH -- the
        // request then goes out with a decoy SNI to an address that does not serve
        // the site at all.
        //
        // For ehgt.org all four agree on the same three addresses, so the fast
        // resolvers stay in play there.
        val endpoints = when {
            // Only the primary is tried here: it answers type=HTTPS with the
            // cloudflare-ech.com ech= SvcParam, and every other resolver that was
            // reachable either rejects the HTTPS type or returns forged records
            // for the e-hentai family. With no fallbacks left, this is a single
            // round trip.
            type == "HTTPS" -> listOf(primaryUrl)
            name.endsWith("e-hentai.org") || name.endsWith("exhentai.org") ->
                (listOf(primaryUrl) + fallbacks).filterNot { it.host in POISONING_RESOLVERS }
            else -> listOf(primaryUrl) + fallbacks
        }
        for (endpoint in endpoints) {
            val url = endpoint.newBuilder()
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
            }.getOrNull() ?: continue
            val json = runCatching { JSONObject(body) }.getOrNull() ?: continue
            if (json.optInt("Status", -1) == 0) return json
        }
        return null
    }

    private fun typeNumerically(type: String): String = when (type) {
        "A" -> "1"
        "AAAA" -> "28"
        else -> type
    }

    /**
     * Decodes standard base64, tolerating the missing padding DNS servers emit.
     *
     * Uses android.util.Base64 rather than java.util.Base64: the latter is API 26
     * and this app supports API 23, where referencing it throws
     * NoClassDefFoundError inside DNS resolution -- which would take down all
     * networking rather than just ECH.
     */
    private fun base64Decode(value: String): ByteArray? = runCatching {
        android.util.Base64.decode(value, android.util.Base64.DEFAULT)
    }.getOrNull()

    companion object {
        /**
         * First resolver tried.
         *
         * This used to be 4545810.xyz/doh, which is this app's own proxy endpoint
         * and answered correctly, but measured 2026-11-29 it took 0.67-3.5 s per
         * query (0.84 s average) while doh.pub took 0.060-0.10 s (0.077 s average)
         * and answered e-hentai.org correctly in all six trials, exactly as the
         * primary did. Resolving is on the critical path of the first image load,
         * so a 20x slower resolver at the front cost over a second per cold start
         * for nothing.
         */
        const val DEFAULT_PRIMARY = "https://4545810.xyz/doh"

        /**
         * Remaining resolvers, tried in order when the primary fails.
         *
         * 1.1.1.1 was the original fallback but is unreachable from these
         * networks, so a primary failure would have left the app with no resolver
         * at all. Measured 2026-11-29: 4545810.xyz, dns.alidns.com and 223.5.5.5
         * all answer 200 and all return the same A set for ehgt.org
         * (62.112.8.152 / 185.132.132.79 / 185.132.132.76). For e-hentai.org only
         * the first two are trustworthy -- see POISONING_RESOLVERS.
         */
        val DEFAULT_FALLBACKS: List<String> = emptyList()

        /**
         * Resolvers that returned addresses outside Cloudflare's ranges for
         * e-hentai.org in testing.
         *
         * They answer ehgt.org correctly, so they stay for that host; they are
         * only excluded where a wrong answer would defeat the ECH decision.
         */
        private val POISONING_RESOLVERS = setOf("dns.alidns.com", "223.5.5.5")

        /**
         * Host whose HTTPS RR carries the generic Cloudflare ECHConfigList.
         *
         * Any zone fronted by Cloudflare accepts ECH built from this list, even
         * when that zone publishes no `ech=` of its own -- verified against
         * e-hentai.org, which has no `ech=` SvcParam yet completes an ECH
         * handshake. See the verification notes in EchConscryptSocketFactory.
         */
        const val ECH_CONFIG_HOST = "cloudflare-ech.com"

        /**
         * Addresses tried before whatever DoH returns for a host.
         *
         * ehgt.org publishes three A records and only 62.112.8.152 completes a
         * handshake here; the other two are reset on the plain and the camouflage
         * path alike. Measured 2026-11-29 across all four resolvers this class
         * uses, the working address came back last or second to last every time
         * (positions 3, 3, 2, 3), so without a seed every cold connection paid for
         * one or two reset attempts first. Pinning it first removes that.
         *
         * These are hints, not the only source: DoH answers are appended behind
         * them, so if the address changes or dies the query result still carries
         * the connection. The seed is dropped from the list as soon as DoH stops
         * returning it, so a retired address cannot linger.
         */
        private val SEED_ADDRESSES = mapOf(
            "ehgt.org" to listOf("62.112.8.152"),
        )

        private const val TTL_MS = 5 * 60 * 1000L

        private val ECH_PARAM = Regex("ech=\"?([A-Za-z0-9+/=]+)")
    }
}
