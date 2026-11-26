package com.openzeekr.app.ble

import org.junit.Assert.*
import org.junit.Test

class DkXCompatibilityTest {
    private fun bytes(s: String) = s.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    private val keyId = bytes("01020304")
    private val phoneId = bytes("1122334455667788")
    private val random = bytes("0011223344556677")

    private fun payload(profile: DkWireProfile) = profile.confirmPayload(
        1, 1700000000, 0, keyId, random, phoneId,
        bytes("010203"), bytes("11223344"), bytes("55667788"),
    )

    @Test fun legacyConfirmHasExactlyTheCapturedLayout() {
        val p = payload(DkWireProfile.ZEEKR_X)
        assertEquals(27, p.size)
        assertArrayEquals(keyId, p.copyOfRange(7, 11))
        assertArrayEquals(phoneId, p.copyOfRange(19, 27))
        val encrypted = DkCrypto.aesCbcEncryptPkcs7(
            DkCrypto.deriveConnectKey("TESTVIN0123456789", random), DkCrypto.CBC_IV, p)
        val wire = DkFrame(0x0101, 1, encrypted, DkWireProfile.ZEEKR_X.version).encode()
        assertEquals(41, wire.size)
        assertEquals(6.toByte(), wire[1])
        assertArrayEquals(wire, DkFrame.decode(wire).encode())
    }

    @Test fun modernConfirmKeepsItsOriginalFortyThreeBytes() {
        val p = payload(DkWireProfile.MODERN)
        assertEquals(43, p.size)
        assertArrayEquals(payload(DkWireProfile.ZEEKR_X), p.copyOfRange(0, 27))
        assertArrayEquals(bytes("01020311223344556677880000000000"), p.copyOfRange(27, 43))
        assertEquals(3.toByte(), DkFrame(0x0101, 1, ByteArray(48)).encode()[1])
        assertEquals(DkWireProfile.MODERN, DkWireProfile.fromId("unknown"))
    }

    @Test fun acceptsBothXReplyVersionsAndExistingVersion() {
        for (version in listOf(2, 3, 6)) {
            val wire = DkFrame(0x0104, 2, ByteArray(838) { (it % 251).toByte() }, version.toByte()).encode()
            val r = DkReassembler()
            var complete: ByteArray? = null
            for (chunk in DkFragmenter.split(wire, 237)) complete = r.feed(chunk)
            assertArrayEquals(wire, complete)
            assertEquals(version.toByte(), DkFrame.decode(complete!!).version)
        }
    }

    @Test fun rejectsCorruptedFramesAndUnsupportedVersion() {
        val wire = DkFrame(0x0102, 2, ByteArray(16), 6).encode()
        wire[9] = 1
        assertThrows(DkFrameException::class.java) { DkFrame.decode(wire) }
        assertNull(DkReassembler().feed(bytes("fe070019010202") + ByteArray(18)))
        assertNull(DkReassembler().feed(bytes("fe06ffff010202") + ByteArray(18)))
    }

    @Test fun droppedOrReorderedFragmentsCannotCompleteAFrame() {
        val wire = DkFrame(0x0104, 2, ByteArray(838), 2).encode()
        val chunks = DkFragmenter.split(wire, 237)
        val r = DkReassembler()
        assertNull(r.feed(chunks[0]))
        assertNull(r.feed(chunks[2]))
        assertNull(r.feed(chunks[1]))
        // A new complete start recovers the stream after a broken previous frame.
        val next = DkFrame(0x0102, 2, ByteArray(16), 6).encode()
        assertArrayEquals(next, r.feed(next))
    }

}
