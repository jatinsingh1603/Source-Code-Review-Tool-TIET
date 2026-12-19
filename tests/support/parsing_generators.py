"""Small, independently valid statements, combined into generated Python/JS programs.

Each snippet is syntactically complete on its own (a top-level statement or definition); joining
any ordering of them with blank lines still parses cleanly, which is what lets
``test_extraction_hypothesis.py`` vary shape without a real grammar-based generator.
"""

_PYTHON_SNIPPETS = [
    "def top_level(a, b):\n    return a + b\n",
    (
        'class Widget:\n    """A docstring."""\n\n'
        "    def method(self, x):\n        # a comment\n        return x\n"
    ),
    "value = 'hello ' + name\n",
    'query = "SELECT * FROM t WHERE id = %s" % value\n',
    "items = [i * 2 for i in range(10) if i % 2 == 0]\n",
    "async def fetch(url):\n    return await client.get(url)\n",
    "with open('data.txt') as handle:\n    contents = handle.read()\n",
    "greeting = f'hi {name}, total {1 + 2}'\n",
]

_JAVASCRIPT_SNIPPETS = [
    "function topLevel(a, b) {\n  return a + b;\n}\n",
    "class Widget {\n  // a comment\n  method(x) {\n    return x;\n  }\n}\n",
    "const value = 'hello ' + name;\n",
    "const query = 'SELECT * FROM t WHERE id = ' + value;\n",
    "const items = [1, 2, 3].filter((i) => i % 2 === 0);\n",
    "async function fetchData(url) {\n  return await fetch(url);\n}\n",
    "const { a, b } = require('./module');\n",
    "const greeting = `hi ${name}, total ${1 + 2}`;\n",
]


def python_program(order: list[int]) -> str:
    """A valid Python program combining the snippet pool in ``order`` (a permutation of 0..7)."""
    return "\n".join(_PYTHON_SNIPPETS[i] for i in order)


def javascript_program(order: list[int]) -> str:
    """A valid JS program combining the snippet pool in ``order`` (a permutation of 0..7)."""
    return "\n".join(_JAVASCRIPT_SNIPPETS[i] for i in order)


_JAVA_SNIPPETS = [
    ("class TopLevel {\n    int add(int a, int b) {\n        return a + b;\n    }\n}\n"),
    ("class Widget {\n    // a comment\n    int method(int x) {\n        return x;\n    }\n}\n"),
    (
        "class Greeter {\n"
        "    String hello(String name) {\n"
        '        return "hello " + name;\n'
        "    }\n"
        "}\n"
    ),
    (
        "class Query {\n"
        "    String q(String id) {\n"
        '        return "SELECT * FROM t WHERE id = " + id;\n'
        "    }\n"
        "}\n"
    ),
    (
        "class Lists {\n"
        "    void each(java.util.List<Integer> xs) {\n"
        "        xs.forEach(i -> use(i * 2));\n"
        "    }\n"
        "}\n"
    ),
    (
        "class Loops {\n"
        "    int sum(int n) {\n"
        "        int t = 0;\n"
        "        for (int i = 0; i < n; i++) { t += i; }\n"
        "        return t;\n"
        "    }\n"
        "}\n"
    ),
    (
        "class Files {\n"
        "    void read(java.io.Reader r) throws Exception {\n"
        "        try (java.io.Reader q = r) { q.read(); }\n"
        "    }\n"
        "}\n"
    ),
    ('class Blocks {\n    String text = """\n        hi\n        """;\n}\n'),
]

_GO_SNIPPETS = [
    ("func topLevel(a int, b int) int {\n\treturn a + b\n}\n"),
    (
        "type Widget struct{ size int }\n"
        "\n"
        "// Grow adds to the size.\n"
        "func (w *Widget) Grow(x int) int {\n"
        "\treturn w.size + x\n"
        "}\n"
    ),
    ('var greeting = "hello " + name\n'),
    ('var query = "SELECT * FROM t WHERE id = " + id\n'),
    ("func each(xs []int) {\n\tfor i, x := range xs {\n\t\tuse(i, x)\n\t}\n}\n"),
    ("func closure() func() int {\n\tn := 0\n\treturn func() int { n++; return n }\n}\n"),
    ("func cond(x int) int {\n\tif y := x + 1; y > 2 {\n\t\treturn y\n\t}\n\treturn 0\n}\n"),
    ("const raw = `line one\nline two`\n"),
]


def java_program(order: list[int]) -> str:
    """A valid Java file combining the snippet pool in ``order`` (a permutation of 0..7)."""
    return "\n".join(_JAVA_SNIPPETS[i] for i in order)


def go_program(order: list[int]) -> str:
    """A valid Go file combining the snippet pool in ``order`` (a permutation of 0..7)."""
    return "package generated\n\n" + "\n".join(_GO_SNIPPETS[i] for i in order)


# --- E07-05b: Kotlin, PHP, C#, Ruby, C and C++ ---------------------------------------------
# Each pool holds eight statements that are valid at the top level of a file in any order, so a
# permutation of 0..7 is always a valid program.

_KOTLIN_SNIPPETS = [
    "fun topLevel(a: Int, b: Int): Int = a + b\n",
    "class Widget(val size: Int) {\n    fun grow(x: Int) = size + x\n}\n",
    'val greeting = "hello " + "name"\n',
    'fun query(id: String) = "SELECT * FROM t WHERE id = $id"\n',
    "fun each(xs: List<Int>) {\n    for ((i, x) in xs.withIndex()) println(i + x)\n}\n",
    "fun lambdas(xs: List<Int>) = xs.map { it * 2 }.filter { v -> v > 1 }\n",
    "object Holder {\n    const val LIMIT = 3\n    fun get() = LIMIT\n}\n",
    '/** Documented. */\nfun documented(): String = """raw\ntext"""\n',
]

_PHP_SNIPPETS = [
    "function top_level($a, $b) { return $a + $b; }\n",
    (
        "class Widget {\n    private $size = 1;\n"
        "    public function grow($x) { return $this->size + $x; }\n}\n"
    ),
    '$greeting = "hello " . $name;\n',
    '$query = "SELECT * FROM t WHERE id = $id";\n',
    "foreach ($items as $index => $value) { echo $index . $value; }\n",
    "$closure = function ($x) use ($factor) { return $x * $factor; };\n",
    "$arrow = fn($v) => $v + 1;\n",
    "/** Documented. */\nfunction documented(): string { return 'single'; }\n",
]

_CSHARP_SNIPPETS = [
    "class TopLevel { int Add(int a, int b) => a + b; }\n",
    "class Widget {\n    private int size;\n    public int Grow(int x) { return size + x; }\n}\n",
    'class Greeting { string Text = "hello " + "name"; }\n',
    'class Query { string Of(string id) => $"SELECT * FROM t WHERE id = {id}"; }\n',
    "class Each { void Run(int[] xs) { foreach (var x in xs) { System.Console.Write(x); } } }\n",
    "class Lambdas { System.Func<int, int> F = v => v * 2; }\n",
    "record Point(int X, int Y);\n",
    '/// <summary>Documented.</summary>\nclass Documented { string V = @"verbatim"; }\n',
]

_RUBY_SNIPPETS = [
    "def top_level(a, b)\n  a + b\nend\n",
    (
        "class Widget\n  def initialize(size)\n    @size = size\n  end\n\n"
        "  def grow(x)\n    @size + x\n  end\nend\n"
    ),
    'greeting = "hello " + "name"\n',
    'query = "SELECT * FROM t WHERE id = #{1}"\n',
    "[1, 2].each_with_index { |x, i| puts x + i }\n",
    "adder = ->(a, b) { a + b }\n",
    "module Holder\n  LIMIT = 3\nend\n",
    "# Documented.\ndef documented\n  'single'\nend\n",
]

_C_SNIPPETS = [
    "int top_level(int a, int b) { return a + b; }\n",
    "struct widget { int size; };\n",
    'static const char *greeting = "hello " "name";\n',
    "static int counter = 0;\n",
    "void each(const int *xs, int n) { for (int i = 0; i < n; i++) { counter += xs[i]; } }\n",
    "int shadow(int x) { { int x = 2; counter = x; } return x; }\n",
    "enum level { LOW, HIGH };\n",
    "/** Documented. */\nchar documented(void) { return 'c'; }\n",
]

_CPP_SNIPPETS = [
    "int top_level(int a, int b) { return a + b; }\n",
    (
        "class Widget {\n  int size_ = 1;\n public:\n"
        "  int grow(int x) const { return size_ + x; }\n};\n"
    ),
    'static const char* greeting = "hello";\n',
    "namespace ns { int helper(int v) { return v + 1; } }\n",
    "int lambdas(int a) { auto f = [a](int b) { return a + b; }; return f(1); }\n",
    "template <typename T> T twice(T v) { return v + v; }\n",
    "struct Point { int x = 0; int y = 0; };\n",
    '/// Documented.\nconst char* documented() { return R"(raw)"; }\n',
]


def kotlin_program(order: list[int]) -> str:
    """A valid Kotlin file combining the snippet pool in ``order`` (a permutation of 0..7)."""
    return "package generated\n\n" + "\n".join(_KOTLIN_SNIPPETS[i] for i in order)


def php_program(order: list[int]) -> str:
    """A valid PHP file combining the snippet pool in ``order`` (a permutation of 0..7)."""
    return "<?php\n" + "\n".join(_PHP_SNIPPETS[i] for i in order)


def csharp_program(order: list[int]) -> str:
    """A valid C# file combining the snippet pool in ``order`` (a permutation of 0..7)."""
    return "\n".join(_CSHARP_SNIPPETS[i] for i in order)


def ruby_program(order: list[int]) -> str:
    """A valid Ruby file combining the snippet pool in ``order`` (a permutation of 0..7)."""
    return "\n".join(_RUBY_SNIPPETS[i] for i in order)


def c_program(order: list[int]) -> str:
    """A valid C file combining the snippet pool in ``order`` (a permutation of 0..7)."""
    return "\n".join(_C_SNIPPETS[i] for i in order)


def cpp_program(order: list[int]) -> str:
    """A valid C++ file combining the snippet pool in ``order`` (a permutation of 0..7)."""
    return "\n".join(_CPP_SNIPPETS[i] for i in order)


MORE_PROGRAMS = {
    "kotlin": kotlin_program,
    "php": php_program,
    "csharp": csharp_program,
    "ruby": ruby_program,
    "c": c_program,
    "cpp": cpp_program,
}
