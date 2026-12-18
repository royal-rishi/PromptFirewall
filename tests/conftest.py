"""Shared pytest fixtures: temp-DB app, client, scanner."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import BASE_DIR, Settings
from app.database import Database
from app.main import create_app
from app.security.injection_detector import InjectionDetector, load_rules
from app.services.audit_service import AuditService
from app.services.scanner import Scanner


@pytest.fixture()
def settings(tmp_path: Path) -> Settings:
    return Settings(
        db_path=tmp_path / "test.sqlite3",
        host="127.0.0.1",
        port=8000,
        max_text=8000,
        log_level="WARNING",
        # TestClient's default host; production defaults stay loopback-only.
        allowed_hosts=("127.0.0.1", "localhost", "::1", "testserver"),
        rules_path=BASE_DIR / "config" / "detection_rules.json",
        dataset_path=BASE_DIR / "data" / "evaluation_dataset.jsonl",
        samples_path=BASE_DIR / "data" / "sample_prompts.json",
    )


@pytest.fixture()
def client(settings: Settings) -> TestClient:
    return TestClient(create_app(settings))


@pytest.fixture()
def scanner(settings: Settings) -> Scanner:
    audit = AuditService(Database(settings.db_path))
    return Scanner(InjectionDetector(load_rules(settings.rules_path)), audit)


@pytest.fixture()
def detector() -> InjectionDetector:
    return InjectionDetector(load_rules())
