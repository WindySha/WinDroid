package run.w10m.app

fun main() {
    var checks = 0
    fun verify(value: Boolean) { check(value); checks++ }
    val sizes = listOf(720 to 1600, 1080 to 2400, 1440 to 3200, 1080 to 1920,
        1920 to 1080, 3200 to 1440, 480 to 360, 3840 to 2160, 2208 to 1840)
    for ((w,h) in sizes) for ((gw,gh) in listOf(1440 to 2560, 1080 to 1920, 720 to 1280, 1080 to 2200, 1280 to 720)) {
        val (fw,fh) = DisplayGeometry.fit(w,h,gw,gh)
        verify(fw in 1..w && fh in 1..h)
        verify(fw == w || fh == h)
        // The rounding error is at most one pixel per axis.
        verify(kotlin.math.abs(fw.toDouble()/gw - fh.toDouble()/gh) <= 1.0/minOf(gw,gh))
        for ((view,guest) in listOf(fw to gw, fh to gh)) {
            verify(DisplayGeometry.pixel(-1f,view,guest) == 0)
            verify(DisplayGeometry.pixel(0f,view,guest) == 0)
            verify(DisplayGeometry.pixel(view.toFloat(),view,guest) == guest-1)
            verify(kotlin.math.abs(DisplayGeometry.pixel(view/2f,view,guest)-guest/2) <= 1)
            var last = -1
            for (x in 0..view step maxOf(1,view/50)) {
                val mapped = DisplayGeometry.pixel(x.toFloat(),view,guest)
                verify(mapped in 0 until guest && mapped >= last)
                last = mapped
            }
        }
    }
    for ((w,h) in sizes) {
        val (pw,ph) = DisplayGeometry.orient(w,h,false)
        val (lw,lh) = DisplayGeometry.orient(w,h,true)
        verify(pw <= ph && lw >= lh)
        verify(pw == lh && ph == lw)
        verify(pw.toLong()*ph == w.toLong()*h)
        verify(DisplayGeometry.orient(lw,lh,false) == (pw to ph))
        verify(DisplayGeometry.orient(pw,ph,true) == (lw to lh))
    }
    verify(DisplayGeometry.fit(0,1,1440,2560)==(0 to 0))
    verify(DisplayGeometry.pixel(Float.NaN,100,200)==0)
    verify(DisplayGeometry.safePortrait(1440,3200,0,110,0,120)==(1440 to 2968))
    verify(DisplayGeometry.safePortrait(3200,1440,120,0,110,0)==(1440 to 2968))
    verify(DisplayGeometry.safePortrait(720,1600,12,40,12,40)==(696 to 1520))
    verify(DisplayGeometry.safePortrait(-1,0,0,0,0,0)==(1440 to 2560))
    val (sw,sh) = DisplayGeometry.safePortrait(300,900,0,0,0,0)
    verify(sw == 640 && sh == 1920)
    val (bw,bh) = DisplayGeometry.safePortrait(3000,6000,0,0,0,0)
    verify(bw==1920 && bh==3840)
    verify(DisplayGeometry.safePortrait(100,9000,0,0,0,0)==(1440 to 2560))
    verify(GuestResolutionMode.fromPreference(null, true) == GuestResolutionMode.NATIVE)
    verify(GuestResolutionMode.fromPreference(null, false) == GuestResolutionMode.CLASSIC)
    verify(GuestResolutionMode.fromPreference("unrecognized", true) == GuestResolutionMode.NATIVE)
    verify(GuestResolutionMode.fromPreference("unrecognized", false) == GuestResolutionMode.CLASSIC)
    for (mode in GuestResolutionMode.entries) {
        verify(GuestResolutionMode.fromPreference(mode.preference, true) == mode)
        verify(GuestResolutionMode.fromPreference(mode.preference, false) == mode)
    }
    verify(GuestResolutionMode.NATIVE.fixedResolution == null)
    verify(GuestResolutionMode.CLASSIC.fixedResolution == (1440 to 2560))
    verify(GuestResolutionMode.BALANCED.fixedResolution == (1080 to 1920))
    verify(GuestResolutionMode.LIGHT.fixedResolution == (720 to 1280))
    for (mode in GuestResolutionMode.entries) {
        val (w, h) = mode.fixedResolution ?: continue
        verify(w >= 640 && h <= 3840 && w % 4 == 0 && h % 4 == 0)
        verify(w * 16 == h * 9)
    }
    // Workload proxy only: 1080p has 56.25%, 720p has 25% of the classic frame pixels.
    val (cw, ch) = GuestResolutionMode.CLASSIC.fixedResolution!!
    val (mw, mh) = GuestResolutionMode.BALANCED.fixedResolution!!
    val (lw, lh) = GuestResolutionMode.LIGHT.fixedResolution!!
    verify(mw * mh * 16 == cw * ch * 9)
    verify(lw * lh * 4 == cw * ch)
    // Performance modes cap auto only, preserving an explicit refresh-rate choice.
    verify(GuestResolutionMode.NATIVE.refreshTarget(0, 120) == 120)
    verify(GuestResolutionMode.CLASSIC.refreshTarget(0, 120) == 120)
    verify(GuestResolutionMode.BALANCED.refreshTarget(0, 120) == 60)
    verify(GuestResolutionMode.LIGHT.refreshTarget(0, 90) == 60)
    verify(GuestResolutionMode.LIGHT.refreshTarget(0, 48) == 48)
    verify(GuestResolutionMode.BALANCED.refreshTarget(120, 120) == 120)
    verify(GuestResolutionMode.LIGHT.refreshTarget(120, 90) == 90)
    verify(GuestResolutionMode.LIGHT.refreshTarget(30, 120) == 30)
    val moves = TouchMoves()
    val queued = mutableListOf<TouchMoves.Entry>()
    repeat(1000) { moves.offer("move $it")?.let(queued::add) }
    verify(queued.size==1)
    moves.boundary()
    moves.offer("first after down")?.let(queued::add)
    moves.offer("last after down")?.let(queued::add)
    verify(queued.size==2)
    verify(moves.drain(queued[0])=="move 999")
    verify(moves.offer("final after down")==null)
    verify(moves.drain(queued[1])=="final after down")
    verify(moves.offer("new run") != null)
    println("Passed $checks scale, touch-mapping and ordered backpressure checks; a 1000-event pending MOVE run retained one queue entry.")
}
