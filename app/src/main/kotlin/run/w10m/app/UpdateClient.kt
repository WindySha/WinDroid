package run.w10m.app

import android.os.SystemClock
import android.util.Log
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.security.MessageDigest
import java.util.concurrent.ExecutorCompletionService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Finds the newest [UpdateManifest] by asking all of [GitHubMirrors], and downloads update APKs through them, failing over
 * from one to the next with HTTP Range resume and speed watchdog (adapted from WindySha/Ditto `UpdateClient`).
 */
class UpdateClient(
    private val mirrors: GitHubMirrors,
) {
    /** What [base] said about the newest version after [ms] milliseconds: a [manifest], "there is none" ([missing]), or neither. */
    private class Answer(val base: String, val ms: Long, val manifest: UpdateManifest?, val missing: Boolean, val problem: String?)

    /**
     * The versions that the sources offer, the newest first, or an empty list if none is published (404).
     *
     * Some proxies keep an old `update.json` for up to a day, whatever the request says and with any query behind the address
     * (measured with fastgit.cc). One of them alone cannot tell which version is the newest. So GitHub itself is asked first; if it
     * has not answered after [HEAD_START_MS], all proxies are asked at the same time, and the highest version counts.
     *
     * A proxy can also offer a version that does not exist. That is why this returns the others, too: see [AppUpdater].
     */
    fun published(cancelled: () -> Boolean = { false }): List<UpdateManifest> {
        val pool = Executors.newCachedThreadPool()
        val over = AtomicBoolean(false)
        val stop = { over.get() || cancelled() }
        try {
            val replies = ExecutorCompletionService<Answer>(pool)
            val answers = mutableListOf<Answer>()
            replies.submit { ask(mirrors.official, stop) }
            var waiting = 1
            var askedAll = false
            var deadline = SystemClock.elapsedRealtime() + HEAD_START_MS
            while (true) {
                val left = (deadline - SystemClock.elapsedRealtime()).coerceAtLeast(0L)
                val answer = if (waiting > 0) replies.poll(left, TimeUnit.MILLISECONDS)?.get() else null
                if (cancelled()) throw IOException("cancelled")
                if (answer != null) {
                    waiting--
                    answers += answer
                    if (answer.base == mirrors.official && (answer.manifest != null || answer.missing)) break // the source itself
                    // The slow ones get a little time after the first good answer, as that one may be an old one.
                    if (answer.manifest != null) deadline = minOf(deadline, SystemClock.elapsedRealtime() + SETTLE_MS)
                } else if (!askedAll) {
                    askedAll = true
                    for (base in mirrors.proxies) replies.submit { ask(base, stop) }
                    waiting += mirrors.proxies.size
                    deadline = SystemClock.elapsedRealtime() + GitHubMirrors.CHECK_TIMEOUT_MS
                } else {
                    break // all have answered, or the time is up
                }
            }
            Log.i(TAG, "${UpdateManifest.FILE_NAME}: " + answers.joinToString { "${GitHubMirrors.hostOf(it.base)} ${it.manifest?.versionName ?: it.problem} ${it.ms}ms" })

            val official = answers.find { it.base == mirrors.official }
            if (official?.missing == true) return emptyList()
            val offers = if (official?.manifest != null) listOf(official) else answers.filter { it.manifest != null }
            if (offers.isEmpty()) {
                if (answers.isNotEmpty() && answers.all { it.missing }) return emptyList()
                throw IOException("No update source answered (${answers.joinToString { "${GitHubMirrors.hostOf(it.base)}: ${it.problem}" }})")
            }
            // Of two files for the same version, the one that more sources have comes first.
            val versions = offers.groupBy { it.manifest!! }.entries
                .sortedWith(compareByDescending<Map.Entry<UpdateManifest, List<Answer>>> { it.key.versionCode }.thenByDescending { it.value.size })
            mirrors.remember(versions.first().value.minBy { it.ms }.base)
            return versions.map { it.key }
        } finally {
            over.set(true)
            pool.shutdownNow()
        }
    }

    private fun ask(base: String, cancelled: () -> Boolean): Answer {
        val start = SystemClock.elapsedRealtime()
        fun answer(manifest: UpdateManifest? = null, missing: Boolean = false, problem: String? = null) =
            Answer(base, SystemClock.elapsedRealtime() - start, manifest, missing, problem)
        return try {
            val (status, text) = getText(GitHubMirrors.urlOf(base, UpdateManifest.LATEST_PATH), cancelled)
            when (status) {
                HttpURLConnection.HTTP_OK ->
                    UpdateManifest.parseOrNull(text)?.let { answer(manifest = it) } ?: answer(problem = "invalid file")
                HttpURLConnection.HTTP_NOT_FOUND -> answer(missing = true, problem = "HTTP 404")
                else -> answer(problem = "HTTP $status")
            }
        } catch (e: Exception) {
            answer(problem = e.message ?: e.javaClass.simpleName)
        }
    }

    /**
     * Downloads [update]'s APK into [part] (resuming any partial bytes already present) and returns
     * once the whole file is written and its SHA-256 matches [update.sha256].
     */
    fun download(
        update: UpdateManifest,
        part: File,
        cancelled: () -> Boolean = { false },
        progress: (bytes: Long, host: String) -> Unit,
    ) {
        val tried = mutableSetOf<String>()
        val slow = mutableListOf<String>()
        var base = mirrors.first(update.apkPath, cancelled = cancelled)
        var patient = false
        var attempt = 0

        while (true) {
            if (cancelled()) throw IOException("cancelled")
            attempt++
            tried += base
            val host = GitHubMirrors.hostOf(base)
            val failure: IOException? = try {
                when (fetch(base, update, part, giveUpIfSlow = !patient, cancelled = cancelled, progress = progress)) {
                    Fetched.WHOLE -> {
                        if (sha256(part, cancelled) == update.sha256) return
                        part.delete()
                        IOException("$host served a file whose SHA-256 doesn't match")
                    }
                    Fetched.TOO_SLOW -> {
                        slow += base
                        null
                    }
                }
            } catch (e: IOException) {
                if (cancelled()) throw e
                IOException("$host: ${e.message ?: e.javaClass.simpleName}", e)
            }

            Log.i(TAG, "APK download from $host stopped at ${part.length()}/${update.size}: ${failure?.message ?: "too slow"}")
            if (attempt >= MAX_DOWNLOAD_ATTEMPTS) {
                throw failure ?: IOException("Every update mirror was too slow")
            }
            val next = mirrors.next(update.apkPath, tried, cancelled = cancelled)
                ?: slow.firstOrNull()?.also { patient = true }
            base = next ?: throw failure ?: IOException("No other update mirror works")
        }
    }

    private enum class Fetched { WHOLE, TOO_SLOW }

    private fun fetch(
        base: String,
        update: UpdateManifest,
        part: File,
        giveUpIfSlow: Boolean,
        cancelled: () -> Boolean,
        progress: (bytes: Long, host: String) -> Unit,
    ): Fetched {
        val host = GitHubMirrors.hostOf(base)
        var have = if (part.isFile) part.length() else 0L
        if (have > update.size) {
            part.delete()
            have = 0L
        }
        if (have == update.size) return Fetched.WHOLE

        val conn = mirrors.open(
            GitHubMirrors.urlOf(base, update.apkPath),
            rangeHeader = if (have > 0L) "bytes=$have-" else null,
            acceptHeader = "application/vnd.android.package-archive, application/octet-stream",
            connectTimeoutMs = 12_000,
            readTimeoutMs = 30_000,
            trackActive = true,
            cancelled = cancelled,
        )
        try {
            val code = conn.responseCode
            val contentType = conn.contentType.orEmpty()
            if (contentType.startsWith("text/", ignoreCase = true)) {
                throw IOException("$host served a text/HTML page instead of the APK")
            }
            val append = when (code) {
                HttpURLConnection.HTTP_PARTIAL -> {
                    val rangeStart = parseRangeStart(conn.getHeaderField("Content-Range"))
                    if (rangeStart != have) throw IOException("$host sent unexpected Content-Range (${conn.getHeaderField("Content-Range")})")
                    true
                }
                HttpURLConnection.HTTP_OK -> false
                416 -> {
                    if (have == update.size) return Fetched.WHOLE
                    part.delete()
                    throw IOException("HTTP 416")
                }
                else -> throw IOException("HTTP $code")
            }
            if (!append) have = 0L
            val expectedRemaining = conn.contentLengthLong
            if (expectedRemaining >= 0L && expectedRemaining != update.size - have) {
                throw IOException("$host would send $expectedRemaining bytes, expected ${update.size - have}")
            }

            progress(have, host)
            FileOutputStream(part, append).use { out ->
                val buf = ByteArray(BUFFER_BYTES)
                var windowStart = SystemClock.elapsedRealtime()
                var windowBytes = 0L
                conn.inputStream.use { input ->
                    while (true) {
                        if (cancelled()) throw IOException("cancelled")
                        val n = input.read(buf)
                        if (n < 0) break
                        if (have + n > update.size) throw IOException("$host sent more than ${update.size} bytes")
                        out.write(buf, 0, n)
                        have += n
                        windowBytes += n
                        progress(have, host)
                        val elapsed = SystemClock.elapsedRealtime() - windowStart
                        if (elapsed >= SPEED_WINDOW_MS) {
                            if (giveUpIfSlow && windowBytes * 1_000L / elapsed < MIN_BYTES_PER_SECOND) {
                                out.fd.sync()
                                return Fetched.TOO_SLOW
                            }
                            windowStart += elapsed
                            windowBytes = 0L
                        }
                    }
                }
                out.fd.sync()
            }
            if (have != update.size) throw IOException("ended at $have of ${update.size} bytes")
            return Fetched.WHOLE
        } finally {
            conn.disconnect()
        }
    }

    private fun getText(url: String, cancelled: () -> Boolean): Pair<Int, String> {
        val conn = mirrors.open(
            url,
            acceptHeader = "application/json, text/plain, */*",
            connectTimeoutMs = 5_000,
            readTimeoutMs = 5_000,
            trackActive = false,
            cancelled = cancelled,
        )
        try {
            val code = conn.responseCode
            if (code != HttpURLConnection.HTTP_OK) return code to ""
            val contentType = conn.contentType.orEmpty()
            if (contentType.startsWith("text/html", ignoreCase = true)) {
                throw IOException("served HTML page")
            }
            val out = ByteArrayOutputStream()
            val buf = ByteArray(8192)
            conn.inputStream.use { input ->
                while (true) {
                    if (cancelled()) throw IOException("cancelled")
                    val n = input.read(buf)
                    if (n < 0) break
                    if (out.size() + n > UpdateManifest.MAX_BYTES) {
                        throw IOException("${UpdateManifest.FILE_NAME} is too large")
                    }
                    out.write(buf, 0, n)
                }
            }
            return code to out.toString(Charsets.UTF_8.name())
        } finally {
            conn.disconnect()
        }
    }

    companion object {
        private const val TAG = "UpdateClient"
        private const val MIN_BYTES_PER_SECOND = 48L * 1024
        private const val SPEED_WINDOW_MS = 20_000L
        private const val HEAD_START_MS = 1_500L
        private const val SETTLE_MS = 5_000L
        private const val MAX_DOWNLOAD_ATTEMPTS = 10
        private const val BUFFER_BYTES = 64 * 1024

        private fun parseRangeStart(header: String?): Long? =
            header?.trim()?.removePrefix("bytes")?.trim()?.substringBefore('-')?.toLongOrNull()

        fun sha256(file: File, cancelled: () -> Boolean = { false }): String {
            val md = MessageDigest.getInstance("SHA-256")
            val buf = ByteArray(BUFFER_BYTES)
            FileInputStream(file).use { input ->
                while (true) {
                    if (cancelled()) throw IOException("cancelled")
                    val n = input.read(buf)
                    if (n < 0) break
                    md.update(buf, 0, n)
                }
            }
            return md.digest().joinToString("") { "%02x".format(it) }
        }
    }
}
