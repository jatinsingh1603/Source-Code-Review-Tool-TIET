package com.thapar.marks

fun gradeReport(subjectMarks: Map<String, Int>): List<String> =
    subjectMarks.map { (subjectName, scoredMarks) -> "$subjectName=$scoredMarks" }
