import json

import pytest

import app.generation_checkpoint as checkpoint_module
from app.generation_checkpoint import GenerationCheckpoint


def test_write_retries_when_windows_briefly_locks_the_checkpoint(tmp_path, monkeypatch):
    real_replace = checkpoint_module.os.replace
    attempts = []

    def flaky_replace(source, target):
        attempts.append(target)
        if len(attempts) <= 2:
            raise PermissionError(5, "Access is denied")  # e.g. OneDrive or a reader holds the file
        real_replace(source, target)

    monkeypatch.setattr(checkpoint_module.os, "replace", flaky_replace)
    monkeypatch.setattr(checkpoint_module, "sleep", lambda seconds: None)
    checkpoint = GenerationCheckpoint(tmp_path / "run.json", {"model": "m"})
    checkpoint.save_retrieval("candidate-1", [{"id": 1}])
    assert json.loads((tmp_path / "run.json").read_text())["retrievals"]["candidate-1"] == [{"id": 1}]
    assert len(attempts) == 4  # creation write succeeded on its third try, then one clean write


def test_write_gives_up_after_bounded_retries(tmp_path, monkeypatch):
    def locked(source, target):
        raise PermissionError(5, "Access is denied")

    checkpoint = GenerationCheckpoint(tmp_path / "run.json", {"model": "m"})
    monkeypatch.setattr(checkpoint_module.os, "replace", locked)
    monkeypatch.setattr(checkpoint_module, "sleep", lambda seconds: None)
    with pytest.raises(PermissionError):
        checkpoint.save_retrieval("candidate-1", [])
