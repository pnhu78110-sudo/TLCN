"""Code Scan path policy shared by scanner execution and verification."""

import fnmatch


DEFAULT_CODE_SCAN_EXCLUDES = "node_modules,dist,build,.git,coverage,.venv,venv"
_TEST_DIRECTORIES = ("test", "tests", "__tests__", "testsuite", "testdata", "e2e", "unit-tests", "integration-tests", "*.tests")
# Semgrep applies its built-in test ignores when a checkout has no .semgrepignore.
# Retain the other defaults for the explicitly opted-in scan.
SEMGREP_NON_TEST_IGNORES = """.git
.svn
.hg
_darcs
CVS
build/
vendor/
dist/
*.min.js
.env/
.tox/
node_modules/
.npm/
.yarn/
.venv/
_opam/
_build/
_cargo/
"""

_PYTHON_TEST_FILES = ("test_*.py", "*_test.py", "conftest.py")
_TEST_FILES = _PYTHON_TEST_FILES + (
    "*_test.go", "*_spec.rb", "*_test.rb", "*Test.java", "*Tests.java", "*IT.java",
    "*Test.kt", "*Tests.kt", "*Test.php", "*Test.cs", "*Tests.cs", "*Tests.swift",
) + tuple(
    f"*.{suffix}.{extension}"
    for extension in ("js", "jsx", "ts", "tsx", "mjs", "cjs", "mts", "cts", "vue")
    for suffix in ("test", "spec", "cy", "e2e-spec")
)


def test_source_reason(path):
    parts = path.replace("\\", "/").split("/")
    for directory in parts[:-1]:
        if any(fnmatch.fnmatchcase(directory.casefold(), pattern) for pattern in _TEST_DIRECTORIES):
            return f"Mã kiểm thử · thư mục {directory}"
    name = parts[-1]
    if any(fnmatch.fnmatchcase(name, pattern) for pattern in _TEST_FILES):
        return "Mã kiểm thử · quy ước tên tệp"
    # Ruby's spec directory can also contain API specifications or docs.
    if name.endswith(".rb") and any(part.casefold() == "spec" for part in parts[:-1]):
        return "Mã kiểm thử · thư mục spec"
    return None


def scanner_test_excludes(tool):
    # Include conventional casing on case-sensitive scanners. The shared
    # path policy below still enforces eligibility on returned results.
    dirs = sorted({variant for name in _TEST_DIRECTORIES
                   for variant in (name, name.capitalize(), name.upper())} | {"*.Tests"})
    if tool == "bandit":
        # Bandit compares globs against the absolute native path.
        return [f"*/{directory}/*" for directory in dirs] + [
            f"*/{pattern}" for pattern in _PYTHON_TEST_FILES
        ]
    return [f"{directory}/" for directory in dirs] + [*_TEST_FILES, "**/spec/**/*.rb"]


def split_scan_paths(value):
    return [item.strip().replace("\\", "/") for item in (value or "").replace("\r", "\n").replace("\n", ",").split(",")
            if item.strip()]


def matching_exclusion(relative_path, patterns):
    path = relative_path.replace("\\", "/").removeprefix("./")
    parts = path.split("/")
    for raw_pattern in patterns or ():
        pattern = str(raw_pattern).replace("\\", "/").strip().strip("/")
        if pattern and (pattern in parts or fnmatch.fnmatch(path, pattern) or fnmatch.fnmatch(parts[-1], pattern)):
            return pattern
    return None


def sast_path_exclusion(path, patterns, include_tests):
    pattern = matching_exclusion(path, patterns)
    if pattern:
        return f"Mẫu loại trừ · {pattern}"
    return test_source_reason(path) if include_tests is False else None


def code_comparison_scope(run):
    includes = frozenset(path.removeprefix("./").rstrip("/") or "." for path in split_scan_paths(run.code_scan_include_paths))
    excludes = frozenset(split_scan_paths(run.code_scan_exclude_paths or DEFAULT_CODE_SCAN_EXCLUDES))
    # A legacy run may have used the scanner's own test ignores.
    return includes or frozenset({"."}), excludes, run.code_scan_include_tests
