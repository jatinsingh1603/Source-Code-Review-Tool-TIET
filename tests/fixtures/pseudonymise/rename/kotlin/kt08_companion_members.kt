package com.thapar.library

class BookCatalogue private constructor(val shelfCode: String) {
    companion object {
        private const val DEFAULT_SHELF = "general"
        fun forShelf(shelfCode: String?): BookCatalogue = BookCatalogue(shelfCode ?: DEFAULT_SHELF)
    }
}

fun openCatalogue(): String = BookCatalogue.forShelf(null).shelfCode
