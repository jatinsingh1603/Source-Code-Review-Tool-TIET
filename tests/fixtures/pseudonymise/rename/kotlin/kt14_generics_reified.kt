package com.thapar.store

class RecordVault<Entry : Any> {
    private val storedEntries = mutableListOf<Entry>()
    fun deposit(entry: Entry) { storedEntries.add(entry) }
    fun <Projection> project(mapper: (Entry) -> Projection): List<Projection> = storedEntries.map(mapper)
}
