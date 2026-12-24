# Fork notes

This fork targets mirror sites and keeps its changes consolidated so upstream
merges stay small.

## Upstream

- Upstream: <https://github.com/EhViewer-NekoInverter/EhViewer>
- Releases: <https://github.com/Hana-ame/EhViewer/releases>
- CI builds: <https://github.com/Hana-ame/EhViewer/actions/workflows/ci.yml>

## Fork-only features

- Runtime-configurable mirror endpoint (default `ex.4545810.xyz`) with optional
  `/endpoint` fallback and health check.
- Relative/mirror URL compatibility for gallery, page, list and torrent links.
- Three-step thumbnail fallback for `ehgt.org` (direct, pinned IP + decoy SNI,
  proxy).
- Version-scoped startup notice loaded from `notification.json`.

## Where the changes live

- `app/src/main/kotlin/com/hippo/ehviewer/fork/MirrorCompat.kt` — endpoint
  storage/update, URL normalisation, thumbnail URLs and mirror sign-in layout.
- `app/src/main/kotlin/com/hippo/ehviewer/fork/StartupNotice.kt` — startup notice.
- `app/src/main/kotlin/com/hippo/ehviewer/client/ehgt/EhgtFallbackInterceptor.kt`
  — thumbnail transport fallback.
- Upstream files only keep small hooks: `EhUrl.kt`, the three URL parsers,
  `EhRequestBuilder.kt`, `EhCacheKeyFactory.kt`, `TorrentParser.kt`,
  `SignInScene.kt`, `MainActivity.kt` and `EhApplication.kt`.

## Credits

Copyright 2014-2019 Hippo Seven  
Copyright 2020-2022 NekoInverter  
Copyright 2022-2025 Moedog  
Copyright 2026 Nanaka & Deepseek-V4 Pro

EhViewer is licensed under the GNU General Public License v3 or later.