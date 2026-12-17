; Added to typescript/strings.scm for a .tsx file, parsed with the tsx grammar (see
; codekavach.parsing.loader). JSX text between tags ("<p>Welcome to the lounge</p>") is display
; text written by the client: it is captured so that it is shaped like any other string and never
; reaches a payload in clear.
(jsx_text) @string_content
