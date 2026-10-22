"""Shared fixtures. All evidence used by the tests is synthetic (see dft.utils.synthetic_*)."""
from __future__ import annotations

import os
from pathlib import Path

import pytest


@pytest.fixture
def dft_home(tmp_path, monkeypatch):
    home = tmp_path / "dfthome"
    monkeypatch.setenv("DFT_HOME", str(home))
    import dft.core.app as A
    A._DB = None
    yield home
    if A._DB is not None:
        A._DB.close()
    A._DB = None


@pytest.fixture
def db(dft_home):
    from dft.core.app import get_db
    return get_db()


@pytest.fixture
def case(db):
    from dft.core.cases import CaseManager
    return CaseManager(db).create("Test case", "unit test", "Tester", "Lab")


@pytest.fixture(scope="session")
def samples(tmp_path_factory):
    from dft.utils.sample_data import generate
    out = tmp_path_factory.mktemp("samples")
    generate(out)
    return out


@pytest.fixture
def ctx_factory(tmp_path):
    from dft.plugins.base import AnalysisContext

    def make(target, options=None, evidence=None, settings=None):
        return AnalysisContext(target, options or {}, tmp_path / "work", evidence or {}, None, None, settings or {})
    return make
