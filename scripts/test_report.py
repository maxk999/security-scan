# security-scan: перевірка вибору версії-фіксу (report.pick_fix)
# Створено: 2026-11-14; оновлено: 2026-12-23
# Запуск: python3 -I scripts/test_report.py
import importlib.util
import pathlib

spec = importlib.util.spec_from_file_location("report", pathlib.Path(__file__).with_name("report.py"))
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)

assert r.pick_fix({"6.4.4", "7.3.7", "8.1.6", "8.2.4", "8.3.3"}, "8.2.1") == "8.2.4"
assert r.pick_fix({"1.1.19", "2.1.5", "3.0.7", "5.0.10"}, "5.0.9") == "5.0.10"
assert r.pick_fix({"1.1.19", "2.1.5", "3.0.7"}, "5.0.9") == "1.1.19, 2.1.5, 3.0.7"  # у гілці фіксу немає
assert r.pick_fix({"1.24.13", "1.24.9", "1.25.7"}, "1.24.6") == "1.24.9"  # числами, не рядками
assert r.pick_fix({"2.8.0"}, "") == "2.8.0"
print("ok")

# digest образу не робить ті самі CVE «новими» + «закритими»
assert r.norm("./docker-compose.yml: image postgres:18.7-trixie@sha256:9f4fd4aa") == "./docker-compose.yml: image postgres:18.7-trixie"

# повідомлення: пункти дій за файлами, без CVE-кодів, без власника репо
img = "./docker-compose.yml: image postgres:18.7-trixie"
cur = [{"key": f"k{i}", "kind": "image", "where": img, "pkg": "stdlib v1.24.6", "id": f"CVE-{i}",
        "sev": "CRITICAL" if i == 0 else "HIGH", "fixed": "1.27.3" if i < 3 else "", "title": ""} for i in range(5)]
cur.append({"key": "d1", "kind": "dep", "where": "web/package-lock.json", "pkg": "vite 8.2.1 (npm)", "id": "GHSA-x",
            "sev": "MEDIUM", "fixed": "8.2.4", "title": ""})
r.REPO = "MaxKramR/ShelfViewer"
t = r.telegram_text(cur, [cur[-1]], [], [], False)
print(t)
assert "ShelfViewer</b> — 🔴 потрібна дія" in t and "MaxKramR" not in t and "CVE-" not in t
assert t.index("docker-compose.yml") < t.index("web/package-lock.json")  # критичне першим
assert "vite → <b>8.2.4</b>" in t and "🆕" in t and "Ще 2 без виправлення" in t
print("ok")

# сирий FROM не дублює зібраний образ того ж Dockerfile (навіть коли в зібраному 0 знахідок)
labels = {"./api/Dockerfile (зібраний образ)", "./api/Dockerfile: FROM python:3.14-slim", "./web/Dockerfile: FROM nginx:1"}
assert r.covered_by_build("./api/Dockerfile: FROM python:3.14-slim", labels)
assert not r.covered_by_build("./web/Dockerfile: FROM nginx:1", labels)  # збірка не вдалась — база лишається
assert not r.covered_by_build("./api/Dockerfile (зібраний образ)", labels)
assert not r.covered_by_build("./docker-compose.yml: image postgres:18", labels)
print("ok")

# прибитий образ: знахідка, яку має й свіжа збірка тегу, — «без виправлення» (чекаємо upstream);
# якої у свіжій нема — перепін її закриє, лишається з fixed
import json, tempfile
def vuln(pkg, cve):
    return {"PkgName": pkg, "InstalledVersion": "1", "VulnerabilityID": cve, "Severity": "HIGH", "FixedVersion": "2"}
r.OUT = pathlib.Path(tempfile.mkdtemp())
(r.OUT / "trivy").mkdir()
pin = "./docker-compose.yml: image postgres:18.7-trixie@sha256:c699"
(r.OUT / "trivy/img-1.json").write_text(json.dumps({"_label": pin, "Results": [
    {"Vulnerabilities": [vuln("stdlib", "CVE-gosu"), vuln("openssl", "CVE-ssl")]}]}))
(r.OUT / "trivy/img-2.json").write_text(json.dumps({"_label": "./docker-compose.yml: fresh postgres:18.7-trixie",
    "Results": [{"Vulnerabilities": [vuln("stdlib", "CVE-gosu")]}]}))
fs = {f["id"]: f for f in r.trivy_findings()}
assert set(fs) == {"CVE-gosu", "CVE-ssl"}  # свіжий тег — не окреме місце у звіті
assert fs["CVE-gosu"]["fixed"] == "" and fs["CVE-ssl"]["fixed"] == "2"
(r.OUT / "trivy/img-2.json").unlink()  # свіжий тег не просканувався — поводимось як раніше
assert all(f["fixed"] == "2" for f in r.trivy_findings())

# образ compose без digest уже просканований найсвіжішим — усі знахідки чекають upstream, дій нема
(r.OUT / "trivy/img-1.json").write_text(json.dumps({"_label": "./docker-compose.yml: image caddy:2.11.9",
    "Results": [{"Vulnerabilities": [vuln("openssl", "CVE-ssl")]}]}))
fs = r.trivy_findings()
assert [f["fixed"] for f in fs] == [""]
t = r.telegram_text(fs, fs, [], [], False)
assert "🟢 дій не потрібно" in t and "Що зробити" not in t
r.ONLY_FIXABLE = True
assert not any(r.keep(f) for f in fs)
# зібраний із Dockerfile образ — наша дія, як і раніше
(r.OUT / "trivy/img-1.json").write_text(json.dumps({"_label": "./Dockerfile (зібраний образ)",
    "Results": [{"Vulnerabilities": [vuln("openssl", "CVE-ssl")]}]}))
assert [f["fixed"] for f in r.trivy_findings()] == ["2"]
print("ok")
