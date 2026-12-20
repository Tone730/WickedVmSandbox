"""Emit GitHub Actions ::error:: annotations for test failures.

CI logs need sign-in to view, but annotations are public on the run
page. This module sorts first in discovery and wraps the result
callbacks so every failure/error also prints one annotation line.
Harmless outside CI (just an extra line on failure).
"""
import unittest

_orig_failure = unittest.TextTestResult.addFailure
_orig_error = unittest.TextTestResult.addError


def _annotate(kind, test, err):
    exc = err[1]
    msg = f"{kind}: {test.id()}: {type(exc).__name__}: {exc}"
    print("::error::" + msg.replace("\n", " ")[:500], flush=True)


def _add_failure(self, test, err):
    _annotate("FAIL", test, err)
    return _orig_failure(self, test, err)


def _add_error(self, test, err):
    _annotate("ERROR", test, err)
    return _orig_error(self, test, err)


unittest.TextTestResult.addFailure = _add_failure
unittest.TextTestResult.addError = _add_error


class CiAnnotationHookTests(unittest.TestCase):
    def test_hook_installed(self):
        self.assertIs(unittest.TextTestResult.addFailure, _add_failure)
        self.assertIs(unittest.TextTestResult.addError, _add_error)
