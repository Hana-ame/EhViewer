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

import java.net.InetAddress

/**
 * Cloudflare address ranges.
 *
 * Only used to decide whether ECH can be attempted: Cloudflare terminates ECH at
 * its edge for every zone it fronts, so an address in these ranges is a
 * reliable predictor that an ECH handshake will be accepted. A non-Cloudflare
 * origin cannot complete one at all (measured: `tls: handshake failure` on
 * ehgt.org and raw.githubusercontent.com).
 *
 * The list is Cloudflare's published ipv4/ipv6 ranges. Being wrong here is safe:
 * an address wrongly considered non-Cloudflare simply keeps the normal TLS path.
 */
internal object CloudflareRanges {

    private class Cidr(val network: ByteArray, val prefixBits: Int) {
        fun contains(address: ByteArray): Boolean {
            if (address.size != network.size) return false
            val fullBytes = prefixBits / 8
            for (i in 0 until fullBytes) {
                if (network[i] != address[i]) return false
            }
            val remainder = prefixBits % 8
            if (remainder == 0) return true
            val mask = (0xff shl (8 - remainder)) and 0xff
            return (network[fullBytes].toInt() and mask) == (address[fullBytes].toInt() and mask)
        }
    }

    private val v4 = listOf(
        "173.245.48.0/20",
        "103.21.244.0/22",
        "103.22.200.0/22",
        "103.31.4.0/22",
        "141.101.64.0/18",
        "108.162.192.0/18",
        "190.93.240.0/20",
        "188.114.96.0/20",
        "197.234.240.0/22",
        "198.41.128.0/17",
        "162.158.0.0/15",
        "104.16.0.0/13",
        "104.24.0.0/14",
        "172.64.0.0/13",
        "131.0.72.0/22",
    ).map(::parse)

    private val v6 = listOf(
        "2400:cb00::/32",
        "2606:4700::/32",
        "2803:f800::/32",
        "2405:b500::/32",
        "2405:8100::/32",
        "2a06:98c0::/29",
        "2c0f:f248::/32",
    ).map(::parse)

    private fun parse(cidr: String): Cidr {
        val slash = cidr.indexOf('/')
        val address = InetAddress.getByName(cidr.substring(0, slash)).address
        return Cidr(address, cidr.substring(slash + 1).toInt())
    }

    fun isCloudflare(address: InetAddress): Boolean {
        val bytes = address.address
        val pool = if (bytes.size == 4) v4 else v6
        return pool.any { it.contains(bytes) }
    }
}
