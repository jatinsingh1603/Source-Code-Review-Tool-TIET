# Written by tools/release/homebrew.py; do not edit it by hand.
class Codekavach < Formula
  desc "Privacy-preserving, LLM-assisted secure source code review"
  homepage "https://github.com/jatinsingh1603/Source-Code-Review-Tool-TIET"
  url "https://github.com/jatinsingh1603/Source-Code-Review-Tool-TIET/releases/download/v7.0.0/codekavach-7.0.0.tar.gz"
  version "7.0.0"
  sha256 "0000000000000000000000000000000000000000000000000000000000000000"
  license "MIT"

  head do
    url "https://github.com/jatinsingh1603/Source-Code-Review-Tool-TIET.git", branch: "main"
    depends_on "node" => :build
  end

  depends_on "rust" => :build
  depends_on "uv" => :build
  depends_on "libffi"
  depends_on "openssl@3"
  depends_on "pango"
  depends_on "python@3.13"

  def install
    if build.head?
      system "npm", "--prefix", "ui", "ci", "--no-audit", "--no-fund"
      system "npm", "--prefix", "ui", "run", "build"
    end
    ENV["CODEKAVACH_BUILD_REQUIRE_DASHBOARD"] = "1"
    ENV["UV_PROJECT_ENVIRONMENT"] = libexec
    ENV["UV_PYTHON"] = Formula["python@3.13"].opt_bin/"python3.13"
    ENV["UV_PYTHON_DOWNLOADS"] = "never"
    system "uv", "sync", "--frozen", "--no-dev", "--no-editable", "--extra", "all"
    bin.install_symlink libexec/"bin/codekavach", libexec/"bin/codekavach-mcp"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/codekavach --version") if build.stable?
    (testpath/"app.py").write "import os\nimport sys\nos.system('ls ' + sys.argv[1])\n"
    system bin/"codekavach", "scan", testpath, "--no-llm", "--fail-on", "none"
  end
end
