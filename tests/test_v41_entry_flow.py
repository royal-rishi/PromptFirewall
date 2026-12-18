"""v4.1.0 entry-flow tests: landing-first routing, public plans,
landing live demo wiring, and version sync.

Frontend behaviour is asserted statically (the router/guard are plain
ES modules); the public plans endpoint is exercised over HTTP.
"""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.config import APP_VERSION, BASE_DIR

WEB = Path(BASE_DIR / "web")


def _read(rel: str) -> str:
    return (WEB / rel).read_text(encoding="utf-8")


def test_version_is_410_everywhere() -> None:
    assert APP_VERSION == "4.1.0"
    pyproject = (Path(BASE_DIR) / "pyproject.toml").read_text(encoding="utf-8")
    assert 'version = "4.1.0"' in pyproject
    assert "v4.1.0" in _read("index.html")


def test_router_entry_flow_contract() -> None:
    router = _read("js/router.js")
    # Public vs protected route sets drive the entry flow.
    assert "PUBLIC_ROUTES" in router
    assert "PROTECTED_ROUTES" in router
    for route in ("welcome", "login", "register"):
        assert f'"{route}"' in router.split("PUBLIC_ROUTES")[1].split("]")[0]
    for route in ("applications", "api-keys", "admin", "onboarding"):
        assert f'"{route}"' in router.split("PROTECTED_ROUTES")[1].split("]")[0]
    # No explicit hash -> guard default; public chrome toggle exists.
    assert "defaultRoute" in router
    assert "is-public" in router
    # Local console deep links stay reachable in demo mode.
    assert '"playground"' not in router.split("PROTECTED_ROUTES")[1].split("]")[0]


def test_app_guard_redirects_and_remembers_return_route() -> None:
    app = _read("js/app.js")
    assert "routeGuard" in app
    assert 'state.user ? "overview" : "welcome"' in app
    assert "state.returnTo = route" in app
    assert 'return "login"' in app
    auth = _read("js/views/auth.js")
    assert "state.returnTo" in auth


def test_landing_has_live_demo_and_real_pricing() -> None:
    landing = _read("js/views/landing.js")
    # Live demo runs the real engine, samples are synthetic.
    assert "api.scan(text" in landing
    assert "DEMO_SAMPLES" in landing
    assert "never paste real secrets" in landing
    # Pricing loads from the live catalogue, not hard-coded numbers.
    assert "publicPlans" in landing
    assert "monthly_scan_limit" in landing
    # Animation is present and reduced-motion aware.
    assert "IntersectionObserver" in landing
    assert "prefers-reduced-motion" in landing
    # Entry CTAs exist for both auth states.
    assert '"Get Started"' in landing
    assert '"Sign in"' in landing
    assert '"Open dashboard"' in landing


def test_dashboard_first_run_guidance() -> None:
    overview = _read("js/views/overview.js")
    assert "firstRunCard" in overview
    assert "Create your organization" in overview
    assert "demoModeBanner" in overview
    assert "local demo mode" in overview


def test_public_plans_endpoint_needs_no_auth(client: TestClient) -> None:
    resp = client.get("/api/platform/public/plans")
    assert resp.status_code == 200, resp.text
    plans = resp.json()["plans"]
    codes = [p["code"] for p in plans]
    assert codes[0] == "free"
    assert "enterprise" in codes
    for plan in plans:
        assert plan["monthly_scan_limit"] > 0
        assert plan["max_applications"] > 0
        # Catalogue only: no tenant or user data leaks.
        assert set(plan) == {
            "code", "name", "monthly_scan_limit", "monthly_gateway_limit",
            "max_applications", "max_members",
        }


def test_authenticated_plans_endpoint_still_requires_auth(client: TestClient) -> None:
    assert client.get("/api/platform/plans").status_code == 401
