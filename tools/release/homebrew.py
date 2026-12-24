"""Write the Homebrew formula of CodeKavach (E39-01).

Usage::

    python -m tools.release.homebrew                     # deploy/homebrew/codekavach.rb
    python -m tools.release.homebrew DIR --tag v1.0.0    # DIR/codekavach.rb, for a release

The formula installs the locked packages of ``uv.lock``, each checked against its hash, into a
directory of its own. The committed formula builds the ``main`` branch (``brew install --HEAD``),
because a stable one needs the digest of a source archive that is published. The release workflow
writes that one from the archive it built and attaches it; a tap can then carry it.
"""

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Final

from tools.dev.release_gate import RefusedError, package_version
from tools.release.build import REPO_ROOT, sha256

PROJECT: Final = "https://github.com/jatinsingh1603/Source-Code-Review-Tool-TIET"
COMMITTED: Final = Path("deploy/homebrew/codekavach.rb")
_STABLE: Final = """  url "{url}"
  version "{version}"
  sha256 "{sha256}"
"""
_FORMULA: Final = """# Written by tools/release/homebrew.py; do not edit it by hand.
class Codekavach < Formula
  desc "Privacy-preserving, LLM-assisted secure source code review"
  homepage "{project}"
{stable}  license "MIT"

  head do
    url "{project}.git", branch: "main"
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
    assert_match version.to_s, shell_output("#{{bin}}/codekavach --version") if build.stable?
    (testpath/"app.py").write "import os\\nimport sys\\nos.system('ls ' + sys.argv[1])\\n"
    system bin/"codekavach", "scan", testpath, "--no-llm", "--fail-on", "none"
  end
end
"""


def render_formula(sdist_url: str | None, sha256: str | None, version: str | None) -> str:
    """The formula for a published source archive, or without one only for ``--HEAD``."""
    stable = ""
    if sdist_url and sha256 and version:
        stable = _STABLE.format(url=sdist_url, sha256=sha256, version=version)
    elif sdist_url or sha256 or version:
        raise ValueError("a stable formula needs the address, the digest and the version")
    return _FORMULA.format(project=PROJECT, stable=stable)


def main(argv: Sequence[str] | None = None) -> int:
    """Write the committed formula, or that of a release."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("directory", type=Path, nargs="?")
    parser.add_argument("--tag", help="the tag of the release that carries DIR")
    args = parser.parse_args(argv)
    if (args.directory is None) != (args.tag is None):
        parser.error("DIR and --tag belong together")
    if args.directory is None:
        (REPO_ROOT / COMMITTED).write_text(render_formula(None, None, None), encoding="utf-8")
        sys.stdout.write(f"wrote {COMMITTED}\n")
        return 0
    try:
        version = package_version(args.tag)
        sdist = args.directory / f"codekavach-{version}.tar.gz"
        if not sdist.is_file():
            raise RefusedError(f"{args.directory} holds no {sdist.name}")
    except RefusedError as refused:
        sys.stderr.write(f"{refused}\n")
        return 1
    url = f"{PROJECT}/releases/download/{args.tag}/{sdist.name}"
    text = render_formula(url, sha256(sdist), version)
    (args.directory / COMMITTED.name).write_text(text, encoding="utf-8")
    sys.stdout.write(f"wrote {args.directory / COMMITTED.name}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
