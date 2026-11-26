package com.openzeekr.app.ble

/**
 * GATT-layer fragmentation for DK frames (the layer below [DkFrame]).
 *
 * Observed scheme (from live captures):
 *  - A frame is `FE 03 | len(2 BE) | …`. The first GATT chunk carries the frame
 *    bytes verbatim starting at `FE 03`; `len` tells the receiver the total size.
 *  - Each continuation chunk is prefixed `fragIdx(2 BE) ‖ totalFrags(2 BE)` then
 *    the next slice of frame bytes. Reassembly appends slices until `len` bytes.
 *
 * NOTE: exact per-chunk size depends on the negotiated ATT MTU; the receiver
 * reassembles by total length, so chunk sizing is not critical. Still worth a
 * btsnoop confirm on the first at-car test.
 */
class DkReassembler {
    private var buf = ByteArray(0)
    private var expected = -1
    private var nextFragment = 1
    private var totalFragments = -1

    /** Feed one GATT notification; returns a complete frame's bytes when ready, else null. */
    fun feed(chunk: ByteArray): ByteArray? {
        if (chunk.isEmpty()) return null
        val startsFrame = chunk.size >= 4 && chunk[0] == DkProtocol.MAGIC && DkWireProfile.supports(chunk[1])
        if (startsFrame || buf.isEmpty()) {
            // must be a frame start
            if (startsFrame) {
                reset()
                expected = ((chunk[2].toInt() and 0xFF) shl 8) or (chunk[3].toInt() and 0xFF)
                if (expected !in 9..8192) { reset(); return null }
                buf = chunk.copyOf()
            } else {
                // stray continuation with no active frame — ignore
                return null
            }
        } else {
            if (chunk.size <= 4) { reset(); return null }
            val index = ((chunk[0].toInt() and 0xff) shl 8) or (chunk[1].toInt() and 0xff)
            val total = ((chunk[2].toInt() and 0xff) shl 8) or (chunk[3].toInt() and 0xff)
            if (index != nextFragment || total !in index..8192 || (totalFragments >= 0 && total != totalFragments)) {
                reset(); return null
            }
            totalFragments = total
            nextFragment++
            val slice = chunk.copyOfRange(4, chunk.size)
            buf += slice
            if ((index == total) != (buf.size == expected)) { reset(); return null }
        }
        if (buf.size > expected) { reset(); return null }
        return if (expected == buf.size) {
            val frame = buf.copyOfRange(0, expected)
            reset()
            frame
        } else null
    }

    fun reset() { buf = ByteArray(0); expected = -1; nextFragment = 1; totalFragments = -1 }
}

object DkFragmenter {
    /**
     * Split a full frame into GATT write chunks for [maxChunk]-byte writes.
     * First chunk = frame start (`FE 03…`); continuations get `fragIdx‖total` headers.
     */
    fun split(frame: ByteArray, maxChunk: Int): List<ByteArray> {
        if (frame.size <= maxChunk) return listOf(frame)
        val chunks = ArrayList<ByteArray>()
        chunks.add(frame.copyOfRange(0, maxChunk))
        var off = maxChunk
        val contPayload = maxChunk - 4
        require(contPayload > 0) { "MTU too small" }
        val total = ((frame.size - maxChunk) + contPayload - 1) / contPayload
        var idx = 1
        while (off < frame.size) {
            val end = minOf(off + contPayload, frame.size)
            val body = frame.copyOfRange(off, end)
            val out = ByteArray(4 + body.size)
            out[0] = ((idx ushr 8) and 0xFF).toByte(); out[1] = (idx and 0xFF).toByte()
            out[2] = ((total ushr 8) and 0xFF).toByte(); out[3] = (total and 0xFF).toByte()
            System.arraycopy(body, 0, out, 4, body.size)
            chunks.add(out)
            off = end; idx++
        }
        return chunks
    }
}
