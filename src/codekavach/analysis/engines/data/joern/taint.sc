// CodeKavach's own Joern query script (E15-03). Licensed under the MIT licence with CodeKavach.
//
// Imports the source tree, asks the data-flow engine which request-controlled values reach a
// command, query, file, deserialisation or markup sink, and writes one JSON object per flow to
// outFile. Only file names, line numbers and rule names are written, never code text: the
// adapter reads the steps' code from the scan root itself.

import io.shiftleft.semanticcpg.language.*
import io.joern.dataflowengineoss.language.*
import io.joern.dataflowengineoss.queryengine.EngineContext

val Sources = "(?i)(getParameter|getHeader|getQueryString|getenv|readLine|recv|input|argv|_GET|_POST|_REQUEST|_COOKIE|request)"

val Sinks = Seq(
  ("joern.command-injection", 78, "(?i)(exec|system|popen|shell_exec|passthru|Runtime\\.exec|ProcessBuilder|spawn)"),
  ("joern.sql-injection", 89, "(?i)(executeQuery|executeUpdate|execute|query|mysqli_query|prepareStatement|raw)"),
  ("joern.path-traversal", 22, "(?i)(fopen|open|File|readFile|file_get_contents|include|require)"),
  ("joern.deserialisation", 502, "(?i)(readObject|unserialize|pickle\\.loads|yaml\\.load)"),
  ("joern.xss", 79, "(?i)(echo|print|write|innerHTML|send)")
)

def quote(text: String): String =
  "\"" + text.flatMap {
    case '"' => "\\\""
    case '\\' => "\\\\"
    case c if c < ' ' => " "
    case c => c.toString
  } + "\""

@main def exec(inputPath: String, outFile: String) = {
  importCode(inputPath)
  given EngineContext = EngineContext()
  val sources = cpg.call.name(Sources) ++ cpg.identifier.name(Sources)
  val flows = Sinks.flatMap { case (rule, cwe, pattern) =>
    cpg.call.name(pattern).argument.reachableByFlows(sources).l.map { path =>
      val steps = path.elements.flatMap { node =>
        for {
          file <- node.file.name.headOption
          line <- node.lineNumber
        } yield s"{\"file\":${quote(file)},\"line\":$line}"
      }
      s"{\"rule\":${quote(rule)},\"cwe\":$cwe,\"steps\":[${steps.mkString(",")}]}"
    }
  }
  java.nio.file.Files.writeString(
    java.nio.file.Paths.get(outFile),
    flows.mkString("[", ",\n", "]")
  )
}
