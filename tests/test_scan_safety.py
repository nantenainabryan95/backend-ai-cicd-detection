"""Un scanner défaillant ne doit jamais produire un faux résultat rassurant."""
import subprocess
from unittest.mock import patch

import pytest
from fastapi import HTTPException

from app.config import settings
from app.main import _check_target_path
from app.scanners.gitleaks import run_gitleaks_scan
from app.scanners.semgrep import run_semgrep_scan


def test_target_outside_scan_root_is_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "scan_root", str(tmp_path / "allowed"))
    with pytest.raises(HTTPException) as error:
        _check_target_path(str(tmp_path))
    assert error.value.status_code == 400


def test_nested_symlink_is_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "scan_root", str(tmp_path))
    target = tmp_path / "project"
    target.mkdir()
    (target / "escape").symlink_to("/etc")
    with pytest.raises(HTTPException):
        _check_target_path(str(target))


def test_valid_target_is_accepted(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "scan_root", str(tmp_path))
    (tmp_path / "app.py").write_text("print('hello')")
    _check_target_path(str(tmp_path))


def test_gitleaks_docker_failure_does_not_mean_zero_findings(tmp_path):
    failure = subprocess.CompletedProcess([], 125, "", "Docker unavailable")
    with patch("app.scanners.gitleaks.subprocess.run", return_value=failure):
        with pytest.raises(RuntimeError, match="Gitleaks a échoué"):
            run_gitleaks_scan(str(tmp_path))


def test_gitleaks_missing_report_is_failure(tmp_path):
    with patch("app.scanners.gitleaks.subprocess.run", return_value=subprocess.CompletedProcess([], 0, "", "")):
        with pytest.raises(RuntimeError, match="aucun rapport"):
            run_gitleaks_scan(str(tmp_path))


def test_semgrep_error_output_is_not_accepted_as_empty_scan(tmp_path):
    failure = subprocess.CompletedProcess([], 2, '{"results": [], "errors": ["failed"]}', "")
    with patch("app.scanners.semgrep.subprocess.run", return_value=failure):
        with pytest.raises(RuntimeError, match="Semgrep a échoué"):
            run_semgrep_scan(str(tmp_path))
