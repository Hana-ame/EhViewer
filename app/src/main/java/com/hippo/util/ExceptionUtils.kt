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
package com.hippo.util

import android.util.Log
import com.hippo.ehviewer.GetText.getString
import com.hippo.ehviewer.R
import com.hippo.ehviewer.client.exception.CloudflareBypassException
import com.hippo.ehviewer.client.exception.EhException
import com.hippo.network.StatusCodeException
import java.net.MalformedURLException
import java.net.ProtocolException
import java.net.SocketException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import javax.net.ssl.SSLException

object ExceptionUtils {
    fun getReadableString(e: Throwable?): String {
        e?.let { Log.e("ExceptionUtils", "Error", it) }

        if (e?.cause is CloudflareBypassException) {
            return e.cause!!.message!!
        }

        return when (e) {
            is MalformedURLException -> {
                getString(R.string.error_invalid_url)
            }
            is SocketTimeoutException -> {
                getString(R.string.error_timeout)
            }
            is UnknownHostException -> {
                getString(R.string.error_unknown_host)
            }
            is StatusCodeException -> {
                val sb = StringBuilder()
                sb.append(getString(R.string.error_bad_status_code, e.responseCode))
                if (e.isIdentifiedResponseCode) {
                    sb.append(", ").append(e.message)
                }
                sb.toString()
            }
            is ProtocolException if e.message!!.startsWith("Too many follow-up requests:") -> {
                getString(R.string.error_redirection)
            }
            is ProtocolException, is SocketException, is SSLException -> {
                // The generic "network error" string hides which failure it was -- a
                // TLS reset, a timeout, or a DNS miss all look identical to the user
                // and none of them say which host or address was tried. Surface the
                // whole cause chain and the exception type so the visible error
                // carries the diagnostic that would otherwise need a full logcat to
                // surface.
                val sb = StringBuilder()
                var t: Throwable? = e
                var depth = 0
                while (t != null && depth < 3) {
                    val detail = t.message?.takeIf { it.isNotBlank() } ?: t.javaClass.simpleName
                    sb.append(detail)
                    t = t.cause
                    if (t != null && depth < 2) sb.append(" <- ")
                    depth++
                }
                getString(R.string.error_socket) + " [" + e.javaClass.simpleName + ": " + sb + "]"
            }
            is EhException -> {
                e.message!!
            }
            else -> {
                getString(R.string.error_unknown)
            }
        }
    }

    fun throwIfFatal(t: Throwable) {
        // values here derived from https://github.com/ReactiveX/RxJava/issues/748#issuecomment-32471495
        when (t) {
            is VirtualMachineError -> {
                throw t
            }
            is ThreadDeath -> {
                throw t
            }
            is LinkageError -> {
                throw t
            }
        }
    }
}
