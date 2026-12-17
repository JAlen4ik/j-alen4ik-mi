"""Optional Chromium test. Uses only the bundled corpus on a local server."""
import argparse
from pathlib import Path
from playwright.sync_api import sync_playwright, expect

ROOT=Path(__file__).resolve().parents[1]
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--port",type=int,default=8765)
    p.add_argument("--chromium");p.add_argument("--screenshot-dir",type=Path)
    a=p.parse_args()
    base="http://127.0.0.1:"+str(a.port)
    with sync_playwright() as pw:
        launch={"headless":True}
        if a.chromium:launch["executable_path"]=a.chromium
        browser=pw.chromium.launch(**launch)
        page=browser.new_page(viewport={"width":1366,"height":850},accept_downloads=True)
        page.context.grant_permissions(["clipboard-read","clipboard-write"],origin=base)
        errors=[];network=[]
        page.on("pageerror",lambda exc:errors.append(str(exc)))
        page.on("request",lambda request:network.append(request.url))
        page.goto(base);expect(page.get_by_role("heading",name="Analysis overview")).to_be_visible()
        expect(page.locator(".brandmark")).to_have_text("JM")
        page.locator('nav a[href="#submit"]').click()
        page.locator("input[type=file]").set_input_files(str(ROOT/"fixtures/samples/wx-layout-pe.bin"))
        page.get_by_role("button",name="Start analysis").click()
        expect(page.get_by_role("heading",name="SOC summary",exact=True)).to_be_visible(timeout=580000)
        expect(page.get_by_text("Suspicious",exact=True)).to_be_visible()
        expect(page.get_by_role("heading",name="What to check next")).to_be_visible()
        expect(page.locator(".soc-findings")).to_contain_text(".text")
        if a.screenshot_dir:
            a.screenshot_dir.mkdir(parents=True,exist_ok=True)
            page.screenshot(path=str(a.screenshot_dir/"summary.png"))
        page.get_by_role("button",name="Copy to case notes").click()
        expect(page.get_by_role("status")).to_have_text("Summary copied")
        ticket=page.evaluate("navigator.clipboard.readText()")
        assert "ATW verdict — Suspicious" in ticket and "SHA-256 — " in ticket
        assert "ledger.example.test" in ticket and "Evidence — E-" in ticket
        page.get_by_role("link",name="Write and execute permissions").click()
        expect(page.locator("details.selected")).to_contain_text("Write and execute flags are set.")
        with page.expect_download() as d:
            page.get_by_role("link",name="PDF",exact=True).click()
        assert Path(d.value.path()).read_bytes()[:4]==b"%PDF"
        page.get_by_role("link",name="Indicators",exact=True).click()
        expect(page.get_by_text("ledger.example.test",exact=True)).to_be_visible()
        page.locator(".ref").first.click()
        expect(page.locator("details.selected")).to_be_visible()
        page.get_by_role("button",name="Show original source").click()
        expect(page.locator(".panel").filter(has=page.get_by_role("heading",name="Original output")).locator("pre")).to_contain_text("ledger.example.test")
        page.get_by_role("link",name="Functions",exact=True).click()
        expect(page.get_by_role("heading",name="Functions",exact=True)).to_be_visible()
        page.get_by_role("link",name="Model hypotheses",exact=True).click()
        expect(page.get_by_role("heading",name="Local model hypotheses")).to_be_visible()
        page.get_by_role("link",name="MITRE ATT&CK",exact=True).click()
        expect(page.get_by_role("heading",name="MITRE ATT&CK")).to_be_visible()
        page.locator('nav a[href="#history"]').click()
        page.get_by_role("searchbox").fill("impossible-example-645")
        expect(page.get_by_text("No matches",exact=True)).to_be_visible()
        page.get_by_role("searchbox").fill("wx-layout")
        expect(page.get_by_role("link",name="wx-layout-pe.bin")).to_be_visible()
        page.locator('nav a[href="#queue"]').click()
        expect(page.get_by_text("Queue is empty")).to_be_visible()
        page.get_by_role("link",name="Settings",exact=True).click()
        expect(page.get_by_role("heading",name="Activity log")).to_be_visible()
        page.locator('nav a[href="#dashboard"]').click()
        expect(page.get_by_text("wx-layout-pe.bin")).to_be_visible()
        if a.screenshot_dir:page.screenshot(path=str(a.screenshot_dir/"desktop.png"))
        page.set_viewport_size({"width":390,"height":844})
        expect(page.locator('nav a[href="#submit"]')).to_be_visible()
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
        page.get_by_role("link",name="wx-layout-pe.bin").click()
        expect(page.get_by_role("heading",name="SOC summary")).to_be_visible()
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
        if a.screenshot_dir:page.screenshot(path=str(a.screenshot_dir/"mobile.png"))
        assert not errors,errors
        assert all(u.startswith(base+"/") for u in network),network
        print("PASS desktop/mobile; upload, SOC summary, clipboard, PDF, evidence links, RE/AI/ATT&CK, history and settings; all requests same-origin.")
        browser.close()
if __name__=="__main__":main()
