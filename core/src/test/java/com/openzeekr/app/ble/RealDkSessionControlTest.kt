package com.openzeekr.app.ble

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.*
import org.junit.Test

class RealDkSessionControlTest {
    // Synthetic session material only. Reflection bypasses the unrelated certificate handshake;
    // every reply still traverses the real frame codec and session GCM decryption/inbound path.
    private val key = ByteArray(16) { (it + 1).toByte() }
    private val iv = ByteArray(12) { (it + 17).toByte() }
    private val header = DkPayload.wrap(0x1234, 0x65010203, byteArrayOf())
    private val can = byteArrayOf(0x12, 0x34, 0x56, 0x78, 0x7F, 0x01, 0x02, 0x03)

    private inner class Vehicle(profile: DkWireProfile = DkWireProfile.ZEEKR_X) : DkTransport {
        lateinit var inbound: (Int, ByteArray) -> Unit
        val ack = CompletableDeferred<DkFrame>()
        var onControl: () -> Unit = {}
        var writeOk = true
        var controls = 0
        val statuses = mutableListOf<Pair<Int, ByteArray>>()
        val session = RealDkSession(this, { null }).apply {
            fun set(name: String, value: Any) {
                RealDkSession::class.java.getDeclaredField(name).apply { isAccessible = true }.set(this, value)
            }
            set("sKey", key)
            set("iv", iv)
            set("wireProfile", profile)
            set("cryptoReady", true)
            set("isEstablished", true)
            onInbound { cmd, payload -> statuses.add(cmd to payload) }
        }

        override suspend fun write(cmd: Int, framed: ByteArray): Boolean {
            val frame = DkFrame.decode(framed)
            assertEquals(cmd, frame.cmdId)
            when (cmd) {
                DkProtocol.CMD_A2V_CONTROL -> {
                    controls++
                    assertEquals(7, DkCrypto.gcmDecrypt(key, iv, frame.body).size)
                    if (writeOk) onControl()
                }
                DkProtocol.CMD_A2V_ACK -> ack.complete(frame)
            }
            return writeOk
        }

        override fun onInbound(handler: (Int, ByteArray) -> Unit) { inbound = handler }
        override fun broadcastRnd(): ByteArray? = null
        override fun close() {}

        fun reply(cmd: Int, plain: ByteArray, encryptionKey: ByteArray = key) {
            val frame = DkFrame.decode(DkFrame(cmd, DkProtocol.INST_CON,
                DkCrypto.gcmEncrypt(encryptionKey, iv, plain)).encode())
            inbound(frame.cmdId, frame.body)
        }

        fun receipt(code: Int = 0x1000) = reply(DkProtocol.CMD_V2A_CMD_RECEIVED,
            header + byteArrayOf((code ushr 8).toByte(), code.toByte()))

        fun status(cmd: Int = DkProtocol.CMD_V2A_VEHICLE_STATUS, data: ByteArray = can) = reply(cmd, header + data)
    }

    @Test fun onlySuccessStatusIsAcceptedAndAllOtherCodesAreRejected() = runBlocking {
        val car = Vehicle()
        for (code in listOf(0x1000, 0x1040, 0x100A, 0x100C, 0x0000, 0xFFFF)) {
            car.onControl = { car.receipt(code) }
            assertEquals("status 0x%04x".format(code),
                if (code == 0x1000) ControlResult.CONFIRMED else ControlResult.REJECTED,
                car.session.control(DkProtocol.CTRL_UNLOCK, 100))
            assertTrue(car.session.lastVerifiedMs > 0)
        }
    }

    @Test fun acceptanceCompletesImmediatelyWithoutAnOptionalStatusWait() = runBlocking {
        val car = Vehicle()
        car.onControl = { car.receipt() }
        val result = async(start = CoroutineStart.UNDISPATCHED) { car.session.control(DkProtocol.CTRL_LOCK, 100) }
        assertTrue("A receipt must complete control without waiting for 0x0112", result.isCompleted)
        assertEquals(ControlResult.CONFIRMED, result.await())
    }

    @Test fun modernControlStillHonorsASeparateRejection() = runBlocking {
        val car = Vehicle(DkWireProfile.MODERN)
        car.onControl = { car.status(); car.receipt() }
        assertEquals(ControlResult.REJECTED, car.session.control(DkOpcodes.CTRL_LOCK, 100))
    }

    @Test fun nonzeroCanBeforeReceiptIsDeliveredWithoutRejectingTheCommand() = runBlocking {
        val car = Vehicle()
        car.onControl = { car.status(); car.receipt() }
        assertEquals(ControlResult.CONFIRMED, car.session.control(DkProtocol.CTRL_UNLOCK, 100))
        assertEquals(DkProtocol.CMD_V2A_VEHICLE_STATUS, car.statuses.single().first)
        assertArrayEquals(can, car.statuses.single().second)
    }

    @Test fun statusAfterAcceptanceStillReachesInboundHandling() = runBlocking {
        val car = Vehicle()
        car.onControl = { car.receipt() }
        assertEquals(ControlResult.CONFIRMED, car.session.control(DkProtocol.CTRL_UNLOCK, 100))
        car.status()
        assertArrayEquals(can, car.statuses.single().second)
        assertEquals(DkProtocol.CMD_A2V_ACK, withTimeout(2000) { car.ack.await() }.cmdId)
    }

    @Test fun statusCannotOverrideARejectedReceipt() = runBlocking {
        val car = Vehicle()
        car.onControl = { car.status(data = ByteArray(8)); car.receipt(0x1040) }
        assertEquals(ControlResult.REJECTED, car.session.control(DkProtocol.CTRL_UNLOCK, 100))
    }

    @Test fun statusAloneDoesNotCompleteControlOrProveLiveness() = runBlocking {
        val car = Vehicle()
        car.onControl = { car.status() }
        assertEquals(ControlResult.NO_RESPONSE, car.session.control(DkProtocol.CTRL_UNLOCK, 30))
        assertFalse(car.session.ping(30))
        assertEquals(0L, car.session.lastVerifiedMs)
        assertEquals(2, car.statuses.size)
    }

    @Test fun statusAckEchoesHeaderOpcodeSuccessProfileAndPlaintextExactly() = runBlocking {
        for (profile in DkWireProfile.entries) {
            for (cmd in listOf(DkProtocol.CMD_V2A_VEHICLE_STATUS, DkProtocol.CMD_V2A_VSTATUS_SYNC)) {
                if (profile == DkWireProfile.MODERN && cmd == DkProtocol.CMD_V2A_VEHICLE_STATUS) continue
                val car = Vehicle(profile)
                car.status(cmd)
                val ack = withTimeout(2000) { car.ack.await() }
                val expectedBody = header + byteArrayOf(0x01, (cmd and 0xFF).toByte(), 0x10, 0x00)
                assertArrayEquals(DkFrame(0xFFFE, 4, expectedBody, profile.version).encode(), ack.encode())
                assertEquals(10, ack.body.size) // no GCM ciphertext/tag
                assertFalse(DkProtocol.isChannel2(ack.cmdId))
                assertArrayEquals(can, car.statuses.single().second)
            }
        }
    }

    @Test fun malformedReceiptsAreIgnoredUntilAValidReceiptArrives() = runBlocking {
        val car = Vehicle()
        val result = async(start = CoroutineStart.UNDISPATCHED) { car.session.control(DkProtocol.CTRL_UNLOCK, 2000) }
        for (size in listOf(0, 1, 5, 6, 7, 9, 16)) {
            car.reply(DkProtocol.CMD_V2A_CMD_RECEIVED, (header + byteArrayOf(0x10, 0x00)).copyOf(size))
            assertFalse("Malformed ${size}B receipt consumed the waiter", result.isCompleted)
            assertEquals(0L, car.session.lastVerifiedMs)
        }
        car.receipt()
        assertEquals(ControlResult.CONFIRMED, result.await())
    }

    @Test fun malformedReceiptsEventuallyTimeOutWithoutConfirmation() = runBlocking {
        val car = Vehicle()
        car.onControl = { car.reply(DkProtocol.CMD_V2A_CMD_RECEIVED, header + byteArrayOf(0x10)) }
        assertEquals(ControlResult.NO_RESPONSE, car.session.control(DkProtocol.CTRL_LOCK, 30))
        assertFalse(car.session.ping(30))
        assertEquals(0L, car.session.lastVerifiedMs)
    }

    @Test fun unauthenticatedReceiptIsIgnoredAndLaterValidReceiptStillWorks() = runBlocking {
        val car = Vehicle()
        val result = async(start = CoroutineStart.UNDISPATCHED) { car.session.control(DkProtocol.CTRL_UNLOCK, 2000) }
        car.reply(DkProtocol.CMD_V2A_CMD_RECEIVED, header + byteArrayOf(0x10, 0x00), ByteArray(16))
        assertFalse(result.isCompleted)
        assertEquals(0L, car.session.lastVerifiedMs)
        car.receipt()
        assertEquals(ControlResult.CONFIRMED, result.await())
    }

    @Test fun unsupportedPingProvesLivenessButDoesNotAcceptAControl() = runBlocking {
        val car = Vehicle()
        car.onControl = { car.receipt(0x1040) }
        assertTrue(car.session.ping(100))
        assertTrue(car.session.lastVerifiedMs > 0)
        assertEquals(ControlResult.REJECTED, car.session.control(DkProtocol.CTRL_UNLOCK, 100))
    }

    @Test fun pingAndControlSerializeTheirReceiptWaiters() = runBlocking {
        val car = Vehicle()
        val ping = async(start = CoroutineStart.UNDISPATCHED) { car.session.ping(2000) }
        val control = async(start = CoroutineStart.UNDISPATCHED) { car.session.control(DkProtocol.CTRL_UNLOCK, 2000) }
        assertEquals(1, car.controls)
        car.onControl = { car.receipt() }
        car.receipt(0x1040)
        assertTrue(ping.await())
        assertEquals(ControlResult.CONFIRMED, control.await())
        assertEquals(2, car.controls)
    }

    @Test fun noReplyTimesOutAndDoesNotLeaveAStaleWaiter() = runBlocking {
        val car = Vehicle()
        assertEquals(ControlResult.NO_RESPONSE, car.session.control(DkProtocol.CTRL_UNLOCK, 30))
        assertFalse(car.session.ping(30))
        car.onControl = { car.receipt() }
        assertEquals(ControlResult.CONFIRMED, car.session.control(DkProtocol.CTRL_LOCK, 100))
    }

    @Test fun failedWriteDoesNotConfirmOrVerifyTheSession() = runBlocking {
        val car = Vehicle().apply { writeOk = false }
        assertEquals(ControlResult.WRITE_FAILED, car.session.control(DkProtocol.CTRL_UNLOCK, 100))
        assertFalse(car.session.ping(100))
        assertEquals(0L, car.session.lastVerifiedMs)
    }

    @Test fun rejectedLockIsNotRetriedOrReportedAsSuccessful() = runBlocking {
        val car = Vehicle()
        var refreshes = 0
        car.onControl = { car.receipt(0x1040) }
        val lock = DkLockController(car.session) { refreshes++; true }
        assertFalse(lock.unlock())
        assertEquals(0, refreshes)
        assertEquals(1, car.controls)
    }

    @Test fun malformedAndUnauthenticatedStatusIsNeitherAcknowledgedNorDelivered() {
        val car = Vehicle()
        for (size in 0..6) car.reply(DkProtocol.CMD_V2A_VEHICLE_STATUS, header.copyOf(size))
        car.reply(DkProtocol.CMD_V2A_VEHICLE_STATUS, header + can, ByteArray(16))
        assertTrue(car.statuses.isEmpty())
        assertFalse(car.ack.isCompleted)
    }

    @Test fun linkDropUnblocksControlAndInvalidatesTheSession() = runBlocking {
        val car = Vehicle()
        val result = async(start = CoroutineStart.UNDISPATCHED) { car.session.control(DkProtocol.CTRL_UNLOCK, 2000) }
        car.session.reset()
        assertEquals(ControlResult.WRITE_FAILED, result.await())
        assertFalse(car.session.isEstablished)
        assertFalse(car.session.ping(30))
        assertEquals(0L, car.session.lastVerifiedMs)
    }
}
