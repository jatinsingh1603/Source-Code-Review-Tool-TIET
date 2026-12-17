; String content only, never the quotes or a template literal's "${...}" substitution: a plain
; string and a template literal's static parts (its quasis) are both "string_fragment" nodes in
; this grammar; template_substitution holds real expressions and is deliberately not matched.
; A regex literal's pattern is captured too, so it can be classified "regex" by context.
(string_fragment) @string_content
(regex_pattern) @string_content
; JSX text between tags ("<p>Welcome to the lounge</p>") is display text written by the client:
; it is captured so that it is shaped like any other string and never reaches a payload in clear.
(jsx_text) @string_content
