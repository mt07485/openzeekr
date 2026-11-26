package com.openzeekr.app.ble

/** Selected explicitly per vehicle; never guess a protocol from an authentication timeout. */
enum class DkWireProfile(val id: String, val version: Byte) {
    MODERN("modern", 0x03),
    ZEEKR_X("zeekr_x", 0x06);

    fun confirmPayload(
        seq: Int, timestamp: Int, initState: Int, keyId: ByteArray,
        random: ByteArray, phoneId: ByteArray, phoneType: ByteArray,
        bigHash: ByteArray, smallHash: ByteArray,
    ): ByteArray {
        require(keyId.size == 4 && phoneId.size == 8) { "Invalid digital key identity length" }
        require(random.size >= 8) { "Missing vehicle broadcast random" }
        val digest = DkCrypto.sha256(random)
        val offset = digest[0].toInt() and 0x0f
        val legacy = byteArrayOf(initState.toByte()) + keyId + digest.copyOfRange(offset, offset + 8) + phoneId
        val tail = if (this == ZEEKR_X) legacy else {
            require(phoneType.size == 3 && bigHash.size == 4 && smallHash.size == 4)
            legacy + phoneType + bigHash + smallHash + ByteArray(4) + byteArrayOf(0)
        }
        return DkPayload.wrap(seq, timestamp, tail)
    }

    companion object {
        fun fromId(id: String): DkWireProfile = entries.firstOrNull { it.id == id } ?: MODERN
        fun supports(version: Byte): Boolean = version == 0x02.toByte() || entries.any { it.version == version }
    }
}
