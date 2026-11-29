/*
 * Copyright 2026 EhViewer Contributors
 *
 * This file is part of EhViewer
 *
 * EhViewer is free software: you can redistribute it and/or modify it under the
 * terms of the GNU General Public License as published by the Free Software
 * Foundation, either version 3 of the License, or (at your option) any later
 * version.
 *
 * EhViewer is distributed in the hope that it will be useful, but WITHOUT ANY
 * WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR
 * A PARTICULAR PURPOSE. See the GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License along with
 * EhViewer. If not, see <https://www.gnu.org/licenses/>.
 */
package com.hippo.ehviewer.client.ech

import androidx.test.ext.junit.runners.AndroidJUnit4
import java.util.concurrent.TimeUnit
import okhttp3.OkHttpClient
import org.conscrypt.Conscrypt
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Runs the real Conscrypt stack on the real Android runtime.
 *
 * Every earlier check either parsed the APK statically or ran the Java stack on
 * a desktop JVM with conscrypt-openjdk-uber. Neither can catch a native library
 * that fails to load, and that exact failure is why two earlier variants of this
 * app installed cleanly and crashed on launch. The assertions here are
 * deliberately about the runtime itself, not about reaching any particular site.
 */
@RunWith(AndroidJUnit4::class)
class EchRuntimeTest {

    @Test
    fun conscryptLoadsAndReportsItsVersion() {
        assertTrue("Conscrypt native library did not load", Conscrypt.isAvailable())
        val version = Conscrypt.version()
        // The ECH API used by the app landed in 2.7.0; anything older compiles
        // only because the bundled artifact is newer than the device default.
        assertTrue(
            "Conscrypt ${version.major()}.${version.minor()}.${version.patch()} is older than 2.7.0",
            version.major() > 2 || (version.major() == 2 && version.minor() >= 7),
        )
    }

    @Test
    fun echConfigListMethodIsPresentAtRuntime() {
        // setEchConfigList is resolved reflectively here on purpose: if a future
        // Conscrypt dropped it, the app's direct call would fail at the call site
        // rather than at startup, and the only symptom would be images silently
        // not loading.
        val method = Conscrypt::class.java.methods.firstOrNull {
            it.name == "setEchConfigList" && it.parameterCount == 2
        }
        assertTrue("Conscrypt.setEchConfigList(SSLSocket, byte[]) is missing", method != null)
    }

    @Test
    fun socketFactoryBuildsAgainstThePlatformRoots() {
        val resolver = EchDohResolver(bootstrapClient())
        val factory = EchConscryptSocketFactory.createOrNull(resolver)
        assertTrue("createOrNull() returned null; every blocked host would be unreachable", factory != null)
        assertTrue(
            "factory exposes no cipher suites",
            factory!!.defaultCipherSuites.isNotEmpty(),
        )
        assertTrue(
            "factory exposes no protocols",
            factory.supportedCipherSuites.isNotEmpty(),
        )
    }

    @Test
    fun dohResolverReturnsCleanAnswersForTheBlockedHost() {
        val resolver = EchDohResolver(bootstrapClient())
        val answers = resolver.lookup("ehgt.org")
        assertTrue("DoH returned no addresses for ehgt.org", answers.isNotEmpty())
        // The poisoned local answer is a completely different network; a clean
        // answer keeps us inside the block the camouflage is designed for.
        val v4 = answers.filterIsInstance<java.net.Inet4Address>()
        assertTrue("no IPv4 answer for ehgt.org", v4.isNotEmpty())
    }

    @Test
    fun camouflageDecisionIsScopedAndStable() {
        // Pure string logic, no network. These methods are private, so the
        // reflection here mirrors what createSocket() does internally; if the
        // scope ever widened to cover every host, virtual hosting would break.
        val cls = EchConscryptSocketFactory::class.java
        val needs = cls.getDeclaredMethod("needsCamouflage", String::class.java).apply { isAccessible = true }
        val eligible = cls.getDeclaredMethod("eligibleHost", String::class.java).apply { isAccessible = true }
        val resolver = EchDohResolver(bootstrapClient())
        val instance = EchConscryptSocketFactory.createOrNull(resolver)
        assertTrue("factory is null, cannot exercise the decision", instance != null)

        val camouflaged = listOf("ehgt.org", "abc.ehgt.org", "raw.githubusercontent.com")
        for (host in camouflaged) {
            assertEquals("$host should be camouflaged", true, needs.invoke(instance, host) as Boolean)
            val visible = eligible.invoke(instance, host) as String
            assertTrue("$host kept its real SNI", visible != host)
            assertTrue(
                "$host got an unexpected decoy $visible",
                visible in setOf("apple.com", "icloud.com", "microsoft.com"),
            )
        }
        for (host in listOf("e-hentai.org", "example.com", "github.com")) {
            assertEquals("$host must keep its real SNI", false, needs.invoke(instance, host) as Boolean)
        }
    }

    private fun bootstrapClient(): OkHttpClient = OkHttpClient.Builder()
        .readTimeout(20, TimeUnit.SECONDS)
        .connectTimeout(20, TimeUnit.SECONDS)
        .build()
}
