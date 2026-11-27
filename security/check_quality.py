"""Check repository source and test prerequisites without reading ignored secrets."""
import argparse
import ast
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
JS_SUFFIXES = {'.js', '.mjs', '.cjs'}


def python_test(path):
    return Path(path).name.startswith('test_') and path.endswith('.py')


def javascript_test(path):
    return bool(re.search(r'(?:\.test|\.spec)\.(?:mjs|cjs|js)$', path))


def inspect_python(path, text):
    """Parse source and require real test definitions in Python test modules."""
    try:
        tree = ast.parse(text, filename=path)
    except (SyntaxError, ValueError):
        return [path + ': invalid Python syntax']
    if python_test(path) and not any(isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                                    and node.name.startswith('test_') for node in ast.walk(tree)):
        return [path + ': no Python test definitions']
    return []


def inspect_javascript_test(path, text):
    """Refuse empty/comment-only JS test placeholders and missing test calls."""
    if not javascript_test(path):
        return []
    # Remove strings before comments so URL text cannot hide a real test call.
    tokens = r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|`(?:\\.|[^`\\])*`|/\*.*?\*/|//[^\n]*"
    code = re.sub(tokens, ' ', text, flags=re.DOTALL)
    if not code.strip() or not re.search(r'\b(?:test|it|describe)\s*\(', code):
        return [path + ': empty JavaScript suite or no test/it/describe calls']
    return []


def javascript_test_requirements(paths):
    """Require product JS tests when frontend application/crypto code is present."""
    product = [path for path in paths if path.startswith('frontend/') and Path(path).suffix in JS_SUFFIXES
               and not javascript_test(path)]
    suites = [path for path in paths if path.startswith('frontend/') and javascript_test(path)]
    return ['Frontend JavaScript exists but no frontend test suite is present.'] if product and not suites else []


def inspect_file(root, relative):
    """Refuse linked source and parse only selected repository code files."""
    path = root / relative
    if path.is_symlink() or not path.resolve().is_relative_to(root.resolve()):
        return [relative + ': linked/outside source is not accepted']
    try:
        text = path.read_text(encoding='utf-8-sig')
    except (OSError, UnicodeError):
        return [relative + ': unreadable UTF-8 source']
    if path.suffix == '.py':
        return inspect_python(relative, text)
    errors = inspect_javascript_test(relative, text)
    try:
        result = subprocess.run(['node', '--check', str(path)], capture_output=True, timeout=20)
        if result.returncode:
            errors.append(relative + ': invalid JavaScript syntax (run node --check locally)')
    except (OSError, subprocess.TimeoutExpired):
        errors.append(relative + ': JavaScript syntax check unavailable/timed out')
    return errors


def repository_paths():
    """List indexed/new source using Git exclusions, never recurse into secrets/caches."""
    result = subprocess.run(['git', 'ls-files', '--cached', '--others', '--exclude-standard', '-z'],
                            cwd=ROOT, capture_output=True, check=True, timeout=15)
    return sorted(set(result.stdout.decode('utf-8').split('\0')) - {''})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--javascript-tests', action='store_true')
    args = parser.parse_args()
    paths = repository_paths()
    source = [path for path in paths if Path(path).suffix in JS_SUFFIXES | {'.py'}]
    if args.javascript_tests:
        errors = javascript_test_requirements(paths)
        suites = [path for path in paths if path.startswith('frontend/') and javascript_test(path)]
        for path in suites:
            errors.extend(inspect_javascript_test(path, (ROOT / path).read_text(encoding='utf-8-sig')))
        if errors:
            print('\n'.join(errors))
            return 1
        if not suites:
            print('Frontend JS tests: NOT APPLICABLE (no frontend JavaScript present).')
            return 0
        return subprocess.run(['node', '--test', '--test-reporter=tap', *suites], cwd=ROOT, timeout=180).returncode
    errors = javascript_test_requirements(paths)
    for path in source:
        errors.extend(inspect_file(ROOT, path))
    for error in errors:
        print(error)
    if not errors:
        print(f'PASS: syntax and test prerequisites for {len(source)} source files.')
    return 1 if errors else 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, subprocess.SubprocessError):
        print('FAIL: source/test checking could not be completed.', file=sys.stderr)
        raise SystemExit(1)
