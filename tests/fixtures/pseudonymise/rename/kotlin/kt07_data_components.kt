package com.thapar.hostel

data class RoomAllotment(val hostelBlock: String, val roomNumber: Int)

fun describeRoom(allotment: RoomAllotment): String {
    val (blockName, roomSlot) = allotment
    val shifted = allotment.copy(roomNumber = roomSlot + 1)
    return blockName + shifted.component2()
}
