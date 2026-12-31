package run.w10m.app

fun main() {
    val moves = TouchMoves()
    val queued = mutableListOf<TouchMoves.Entry>()
    repeat(1000) { moves.offer("move $it")?.let(queued::add) }
    check(queued.size == 1)
    moves.boundary()
    moves.offer("move after boundary")?.let(queued::add)
    moves.offer("last after boundary")?.let(queued::add)
    check(queued.size == 2)
    check(moves.drain(queued[0]) == "move 999")
    check(moves.offer("final after boundary") == null)
    check(moves.drain(queued[1]) == "final after boundary")
    check(moves.offer("new run") != null)
    println("6 ordered touch backpressure checks passed")
}
