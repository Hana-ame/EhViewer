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

import com.hippo.ehviewer.Settings
import com.hippo.network.UrlBuilder

object EhUrl {
    const val SITE_E = 0
    const val SITE_EX = 1

    // Proxy endpoint, configurable on the sign-in (tourist mode) screen.
    val DOMAIN_E: String
        get() = Settings.proxyEndpoint
    val DOMAIN_EX: String
        get() = Settings.proxyEndpoint

    const val DOMAIN_E_OFFICIAL = "e-hentai.org"
    const val HOST_E_OFFICIAL = "https://$DOMAIN_E_OFFICIAL/"
    const val DOMAIN_LOFI = "lofi.e-hentai.org"

    /**
     * Origin used for the ranking list (`/toplist.php`) only.
     *
     * The anonymous-access endpoints stay the default for everything else, but
     * measured 2026-11-29 they answer `/toplist.php` with
     * `302 -> https://810114.xyz` for every `tl=` variant, so the ranking page
     * never loads through them.
     * `e-hentai.org` returns the real page there (200, text/html, via ECH),
     * so ranking falls back to the origin directly.
     *
     * The ECH layer routes this host over blind ECH: it resolves into
     * Cloudflare ranges, so ECH succeeds even though e-hentai.org publishes no
     * `ech=` SvcParam.
     */
    const val RANKING_ORIGIN = "e-hentai.org"

    val HOST_E: String
        get() = "https://$DOMAIN_E/"
    val HOST_EX: String
        get() = "https://$DOMAIN_EX/"

    /** Host prefix for the ranking list; see [RANKING_ORIGIN]. */
    val hostRanking: String
        get() = "https://$RANKING_ORIGIN/"

    private val API_E: String
        get() = "https://$DOMAIN_E/api.php"
    private val API_EX: String
        get() = "https://$DOMAIN_EX/api.php"

    private val URL_FAVORITES_E: String
        get() = HOST_E + "favorites.php"
    private val URL_FAVORITES_EX: String
        get() = HOST_EX + "favorites.php"
    private val URL_IMAGE_SEARCH_E: String
        get() = "https://$DOMAIN_E/upload/image_lookup.php"
    private val URL_IMAGE_SEARCH_EX: String
        get() = "https://$DOMAIN_EX/upload/image_lookup.php"
    private val URL_MY_TAGS_E: String
        get() = HOST_E + "mytags"
    private val URL_MY_TAGS_EX: String
        get() = HOST_EX + "mytags"
    private const val URL_POPULAR_E = HOST_E_OFFICIAL + "popular"
    private const val URL_POPULAR_EX = HOST_E_OFFICIAL + "popular"
    private val URL_WATCHED_E: String
        get() = HOST_E + "watched"
    private val URL_WATCHED_EX: String
        get() = HOST_EX + "watched"
    val URL_UCONFIG_E: String
        get() = HOST_E + "uconfig.php"
    val URL_UCONFIG_EX: String
        get() = HOST_EX + "uconfig.php"

    const val URL_FORUMS = "https://forums.e-hentai.org/"
    const val URL_SIGN_IN = URL_FORUMS + "index.php?act=Login"
    const val URL_REGISTER = URL_FORUMS + "index.php?act=Reg&CODE=00"
    const val API_SIGN_IN = "$URL_SIGN_IN&CODE=01"

    val URL_FUNDS: String
        get() = HOST_E + "exchange.php?t=gp"
    val URL_HOME: String
        get() = HOST_E + "home.php"
    val URL_NEWS: String
        get() = HOST_E + "news.php"

    val REFERER_E: String
        get() = "https://$DOMAIN_E"
    private val REFERER_EX: String
        get() = "https://$DOMAIN_EX"
    private val ORIGIN_E: String
        get() = REFERER_E
    private val ORIGIN_EX: String
        get() = REFERER_EX

    val host: String
        get() = when (Settings.gallerySite) {
            SITE_E -> HOST_E
            SITE_EX -> HOST_EX
            else -> HOST_E
        }

    val favoritesUrl: String
        get() = when (Settings.gallerySite) {
            SITE_E -> URL_FAVORITES_E
            SITE_EX -> URL_FAVORITES_EX
            else -> URL_FAVORITES_E
        }

    val apiUrl: String
        get() = when (Settings.gallerySite) {
            SITE_E -> API_E
            SITE_EX -> API_EX
            else -> API_E
        }

    val referer: String
        get() = when (Settings.gallerySite) {
            SITE_E -> REFERER_E
            SITE_EX -> REFERER_EX
            else -> REFERER_E
        }

    val origin: String
        get() = when (Settings.gallerySite) {
            SITE_E -> ORIGIN_E
            SITE_EX -> ORIGIN_EX
            else -> ORIGIN_E
        }

    val uConfigUrl: String
        get() = when (Settings.gallerySite) {
            SITE_E -> URL_UCONFIG_E
            SITE_EX -> URL_UCONFIG_EX
            else -> URL_UCONFIG_E
        }

    val myTagsUrl: String
        get() = when (Settings.gallerySite) {
            SITE_E -> URL_MY_TAGS_E
            SITE_EX -> URL_MY_TAGS_EX
            else -> URL_MY_TAGS_E
        }

    val popularUrl: String
        get() = when (Settings.gallerySite) {
            SITE_E -> URL_POPULAR_E
            SITE_EX -> URL_POPULAR_EX
            else -> URL_POPULAR_E
        }

    val imageSearchUrl: String
        get() = when (Settings.gallerySite) {
            SITE_E -> URL_IMAGE_SEARCH_E
            SITE_EX -> URL_IMAGE_SEARCH_EX
            else -> URL_IMAGE_SEARCH_E
        }

    val watchedUrl: String
        get() = when (Settings.gallerySite) {
            SITE_E -> URL_WATCHED_E
            SITE_EX -> URL_WATCHED_EX
            else -> URL_WATCHED_E
        }

    fun getGalleryDetailUrl(
        gid: Long,
        token: String?,
        index: Int = 0,
        allComment: Boolean = false,
        sha1: Boolean = false,
    ): String {
        val builder = UrlBuilder(host + "g/" + gid + '/' + token + '/')
        if (index > 0) builder.addQuery("p", index)
        if (allComment) builder.addQuery("hc", 1)
        if (sha1) builder.addQuery("datatags", 1)
        return builder.build()
    }

    fun getGalleryMultiPageViewerUrl(gid: Long, token: String, sha1: Boolean = false): String {
        val builder = UrlBuilder(host + "mpv/" + gid + '/' + token + '/')
        if (sha1) builder.addQuery("datatags", 1)
        return builder.build()
    }

    fun getPageUrl(gid: Long, index: Int, pToken: String): String = host + "s/" + pToken + '/' + gid + '-' + (index + 1)

    fun getAddFavorites(gid: Long, token: String?): String = host + "gallerypopups.php?gid=" + gid + "&t=" + token + "&act=addfav"

    fun getDownloadArchive(gid: Long, token: String?): String = host + "archiver.php?gid=" + gid + "&token=" + token

    fun getTagDefinitionUrl(tag: String): String = "https://ehwiki.org/wiki/" + tag.replace(' ', '_')
}
