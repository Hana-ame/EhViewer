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
package com.hippo.ehviewer.client

import org.junit.Assert.assertEquals
import org.junit.Test

class EhCacheKeyFactoryTest {
    @Test
    fun absoluteExhentaiThumbUsesEhgtHost() {
        assertEquals("https://ehgt.org/c/abc/123-456.jpg", "https://s.exhentai.org/c/abc/123-456.jpg".thumbUrl)
    }

    @Test
    fun absoluteEhgtThumbIsUnchanged() {
        assertEquals("https://ehgt.org/x/y.jpg", "https://ehgt.org/x/y.jpg".thumbUrl)
    }

    @Test
    fun relativeThumbUsesEhgtHost() {
        assertEquals("https://ehgt.org/x/y.jpg", "x/y.jpg".thumbUrl)
    }
}
