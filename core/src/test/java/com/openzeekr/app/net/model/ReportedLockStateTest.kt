package com.openzeekr.app.net.model

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ReportedLockStateTest {
    private fun reportedLocked(fields: String): Boolean? {
        val root = Json.parseToJsonElement(
            """{"additionalVehicleStatus":{"drivingSafetyStatus":{$fields}}}"""
        ).jsonObject
        return VehicleStatus.parse(root).additionalVehicleStatus!!.drivingSafetyStatus!!.reportedLocked
    }

    @Test fun recognizedCodesRetainTheirMeaning() {
        assertEquals(true, reportedLocked(""""centralLockingStatus":"1""""))
        assertEquals(false, reportedLocked(""""centralLockingStatus":0"""))
    }

    @Test fun partialAndUnrecognizedReportsAreUnknown() {
        for (fields in listOf(""""trunkOpenStatus":"0"""", """"centralLockingStatus":null""",
            """"centralLockingStatus":""""", """"centralLockingStatus":"2"""")) {
            assertNull(fields, reportedLocked(fields))
        }
    }
}
