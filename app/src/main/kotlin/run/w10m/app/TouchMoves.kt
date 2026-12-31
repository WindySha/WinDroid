package run.w10m.app

/** At most one unsent MOVE in a consecutive run. A boundary preserves the previous run's
 * last event, before any down/up/cancel/key or other non-coalesced command. Caller synchronizes. */
internal class TouchMoves {
    class Entry(var text: String)
    private var last: Entry? = null
    fun offer(text: String): Entry? {
        last?.let { it.text = text; return null }
        return Entry(text).also { last = it }
    }
    fun boundary() { last = null }
    fun drain(entry: Entry): String {
        if (last === entry) last = null
        return entry.text
    }
}
