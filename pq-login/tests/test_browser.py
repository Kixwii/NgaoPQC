"""Drive the real page in headless Chromium against the real server.

Skipped when Playwright or its browser is unavailable. What this proves that the Node tests cannot:
the CSP lets the page run, IndexedDB really holds only ciphertext, and the passphrase never
appears in any request.
"""
import json

import pytest

sync_api = pytest.importorskip("playwright.sync_api")

PASSPHRASE = "correct horse battery staple"
SECRET_MARKERS = ("correct horse", "battery staple")


@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except Exception as exc:  # browser binary missing
            pytest.skip(f"chromium unavailable: {exc}")
        yield b
        b.close()


def watch(page, requests, problems):
    page.on("request", lambda r: requests.append((r.method, r.url, r.post_data or "")))
    page.on("console", lambda m: problems.append(m.text) if m.type in ("error", "warning") else None)
    page.on("pageerror", lambda e: problems.append(str(e)))


def fill_signin(page, username, passphrase):
    page.fill("#signin-username", username)
    page.fill("#signin-passphrase", passphrase)
    page.click("#panel-signin button[type=submit]")


def read_vaults(page):
    return page.evaluate(
        """() => new Promise((resolve, reject) => {
            const open = indexedDB.open('pq-login');
            open.onerror = () => reject(open.error);
            open.onsuccess = () => {
                const all = open.result.transaction('vaults').objectStore('vaults').getAll();
                all.onsuccess = () => resolve(all.result);
                all.onerror = () => reject(all.error);
            };
        })"""
    )


def test_full_browser_flow(live_server, browser, tmp_path):
    base_url, _ = live_server
    requests, problems = [], []

    ctx = browser.new_context(accept_downloads=True, base_url=base_url)
    page = ctx.new_page()
    watch(page, requests, problems)
    page.goto("/")

    # ---- create ----
    page.click("#tab-create")
    page.fill("#create-username", "browser_alice")
    page.fill("#create-passphrase", PASSPHRASE)
    page.fill("#create-confirm", PASSPHRASE)
    page.click("#panel-create button[type=submit]")
    page.wait_for_selector("#member:not([hidden])", timeout=30_000)
    assert page.inner_text("#member-username") == "browser_alice"
    fp = page.inner_text("#member-fingerprint")
    assert len(fp.replace(" ", "")) == 16

    # ---- what is stored on the device is ciphertext only ----
    vaults = read_vaults(page)
    assert [v["username"] for v in vaults] == ["browser_alice"]
    blob = json.dumps(vaults)
    assert not any(m in blob for m in SECRET_MARKERS)
    assert "secretKey" not in blob

    # ---- the passphrase never leaves the page ----
    assert requests, "expected network traffic"
    assert not any(any(m in body or m in url for m in SECRET_MARKERS) for _, url, body in requests)
    assert all(url.startswith(base_url) for _, url, _ in requests), "no third-party requests"

    # ---- backup download ----
    with page.expect_download() as dl:
        page.click("#download-backup")
    download = dl.value
    assert download.suggested_filename == "pq-login-browser_alice.key.json"
    backup_path = tmp_path / download.suggested_filename
    download.save_as(backup_path)
    backup = json.loads(backup_path.read_text())
    assert backup["username"] == "browser_alice"
    assert not any(m in backup_path.read_text() for m in SECRET_MARKERS)

    # ---- sign out, then wrong passphrase makes no login request ----
    page.click("#signout")
    page.wait_for_selector("#guest:not([hidden])")
    page.reload()
    before = len([r for r in requests if "/login/" in r[1]])
    fill_signin(page, "browser_alice", "this is the wrong passphrase")
    page.wait_for_selector("#alert.error")
    assert "passphrase" in page.inner_text("#alert").lower()
    assert len([r for r in requests if "/login/" in r[1]]) == before

    # ---- correct passphrase after a reload ----
    fill_signin(page, "browser_alice", PASSPHRASE)
    page.wait_for_selector("#member:not([hidden])", timeout=30_000)
    assert page.inner_text("#member-fingerprint") == fp
    assert not any(any(m in body for m in SECRET_MARKERS) for _, _, body in requests)

    # ---- a fresh browser profile has no key until the backup is restored ----
    ctx2 = browser.new_context(base_url=base_url)
    page2 = ctx2.new_page()
    requests2, problems2 = [], []
    watch(page2, requests2, problems2)
    page2.goto("/")
    fill_signin(page2, "browser_alice", PASSPHRASE)
    page2.wait_for_selector("#alert.error")
    assert "no key" in page2.inner_text("#alert").lower()
    assert not [r for r in requests2 if "/login/" in r[1]]

    page2.click("#tab-restore")
    page2.set_input_files("#restore-file", str(backup_path))
    page2.click("#panel-restore button[type=submit]")
    page2.wait_for_selector("#alert.ok")
    assert page2.input_value("#signin-username") == "browser_alice"
    page2.fill("#signin-passphrase", PASSPHRASE)
    page2.click("#panel-signin button[type=submit]")
    page2.wait_for_selector("#member:not([hidden])", timeout=30_000)
    assert page2.inner_text("#member-fingerprint") == fp, "restored key must be the same key"

    page2.click("#signout")
    page2.wait_for_selector("#guest:not([hidden])")

    # ---- no console errors, no CSP violations anywhere ----
    assert problems == [] and problems2 == []
    ctx.close()
    ctx2.close()


def test_page_has_no_inline_script_and_csp_blocks_injection(live_server, browser):
    base_url, _ = live_server
    ctx = browser.new_context(base_url=base_url)
    page = ctx.new_page()
    response = page.goto("/")
    csp = response.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "unsafe-inline" not in csp
    page.evaluate(
        """() => { const s = document.createElement('script'); s.textContent = 'window.__injected = 1'; document.head.append(s); }"""
    )
    assert page.evaluate("window.__injected") is None
    ctx.close()


def test_password_manager_friendly_field_types(live_server, browser):
    base_url, _ = live_server
    ctx = browser.new_context(base_url=base_url)
    page = ctx.new_page()
    page.goto("/")
    assert page.get_attribute("#signin-passphrase", "type") == "password"
    assert page.get_attribute("#create-passphrase", "autocomplete") == "new-password"
    ctx.close()