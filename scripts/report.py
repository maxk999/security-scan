#!/usr/bin/env python3
"""Зводить результати osv-scanner і trivy, порівнює з попереднім запуском
і надсилає в Telegram лише НОВЕ (плюс коротко — що закрито).

Змінні середовища:
  OUT_DIR            каталог з результатами scan.sh (.secscan-out)
  STATE_FILE         файл стану з попереднього запуску (JSON); якщо його немає — це перший запуск
  MIN_SEVERITY       LOW | MEDIUM | HIGH | CRITICAL (за замовчуванням MEDIUM)
  ONLY_FIXABLE       true/false — повідомляти лише про те, для чого є виправлення (за замовчуванням false)
  NOTIFY             true/false — чи надсилати в Telegram
  TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID, TELEGRAM_THREAD_ID (необов'язково: гілка групи)
  REPO, RUN_URL      для заголовка повідомлення
  FAIL_ON            none | HIGH | CRITICAL — завершити з кодом 1, якщо є НОВІ знахідки цього рівня
"""
import html
import json
import os
import pathlib
import re
import sys
import urllib.parse
import urllib.request

SEV_ORDER = {"UNKNOWN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
SEV_ICON = {"CRITICAL": "🟥", "HIGH": "🟧", "MEDIUM": "🟨", "LOW": "⬜", "UNKNOWN": "⬜"}

OUT = pathlib.Path(os.environ.get("OUT_DIR", ".secscan-out"))
STATE_FILE = pathlib.Path(os.environ.get("STATE_FILE", ".secscan-state/state.json"))
MIN_SEV = os.environ.get("MIN_SEVERITY", "MEDIUM").upper()
ONLY_FIXABLE = os.environ.get("ONLY_FIXABLE", "false").lower() == "true"
NOTIFY = os.environ.get("NOTIFY", "true").lower() == "true"
REPO = os.environ.get("REPO", "local")
RUN_URL = os.environ.get("RUN_URL", "")
FAIL_ON = os.environ.get("FAIL_ON", "none").upper()


def cvss_to_sev(score):
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "UNKNOWN"
    if s >= 9.0:
        return "CRITICAL"
    if s >= 7.0:
        return "HIGH"
    if s >= 4.0:
        return "MEDIUM"
    if s > 0:
        return "LOW"
    return "UNKNOWN"


def osv_findings():
    p = OUT / "osv.json"
    if not p.exists():
        return []
    data = json.loads(p.read_text() or "{}")
    res = []
    for r in data.get("results") or []:
        src = os.path.relpath(r.get("source", {}).get("path", "?"), os.getcwd())
        for pk in r.get("packages") or []:
            pkg = pk.get("package", {})
            vulns = {v["id"]: v for v in pk.get("vulnerabilities") or []}
            for g in pk.get("groups") or []:
                ids = g.get("ids") or []
                aliases = g.get("aliases") or ids
                cve = next((a for a in aliases if a.startswith("CVE-")), None)
                main_id = cve or next((a for a in aliases if a.startswith("GHSA-")), ids[0] if ids else "?")
                fixed, summary = set(), ""
                for i in ids:
                    v = vulns.get(i, {})
                    summary = summary or v.get("summary") or ""
                    for a in v.get("affected") or []:
                        if a.get("package", {}).get("name", "").lower() not in ("", pkg.get("name", "").lower()):
                            continue
                        for rg in a.get("ranges") or []:
                            if rg.get("type") == "GIT":
                                continue
                            for e in rg.get("events") or []:
                                if "fixed" in e:
                                    fixed.add(e["fixed"])
                res.append({
                    "key": f"osv|{src}|{pkg.get('ecosystem')}|{pkg.get('name')}|{pkg.get('version')}|{main_id}",
                    "kind": "dep",
                    "where": src,
                    "pkg": f"{pkg.get('name')} {pkg.get('version')} ({pkg.get('ecosystem')})",
                    "id": main_id,
                    "sev": cvss_to_sev(g.get("max_severity")),
                    "fixed": pick_fix(fixed, pkg.get("version") or ""),
                    "title": summary[:120],
                })
    return res


BUILT = " (зібраний образ)"


def covered_by_build(where, labels):
    """Знахідка сирого `FROM` для Dockerfile, чий зібраний образ теж проскановано: у прод іде зібраний,
    а його apt/apk upgrade зазвичай уже закрив пакет. Інакше файл щодня «червоний» через базу, якої
    в проді нема, і кожна перезбірка бази на Docker Hub шле нове повідомлення. EOL бази лишається —
    його видно лише на FROM."""
    df, sep, _ = where.partition(": FROM ")
    return bool(sep) and df + BUILT in labels


def trivy_findings():
    res, eol, labels, fresh = [], [], set(), {}
    for p in sorted((OUT / "trivy").glob("img-*.json")):
        d = json.loads(p.read_text() or "{}")
        raw = d.get("_label", d.get("ArtifactName", "?"))
        label = norm(raw)
        # Образ compose без digest: Trivy щойно взяв найсвіжішу збірку тегу, тож pull нічого не закриє —
        # чекаємо upstream (див. wait_upstream). Новіші теги пропонує Dependabot.
        latest = ": image " in raw and not DIGEST.search(raw)
        if FRESH in label:
            fresh[label.replace(FRESH, ": image ", 1)] = {
                (v.get("PkgName"), v.get("VulnerabilityID"))
                for r in d.get("Results") or [] for v in r.get("Vulnerabilities") or []}
            continue
        labels.add(label)
        os_md = (d.get("Metadata") or {}).get("OS") or {}
        if os_md.get("EOSL"):
            eol.append({
                "key": f"eol|{label}|{os_md.get('Family')}|{os_md.get('Name')}",
                "kind": "eol", "where": label, "id": "EOL",
                "pkg": f"{os_md.get('Family')} {os_md.get('Name')}", "sev": "HIGH",
                "fixed": "перейти на підтримувану гілку", "title": "Гілка ОС більше не отримує оновлень безпеки",
            })
        for r in d.get("Results") or []:
            for v in r.get("Vulnerabilities") or []:
                res.append({
                    "key": f"trivy|{label}|{v.get('PkgName')}|{v.get('InstalledVersion')}|{v.get('VulnerabilityID')}",
                    "kind": "image", "where": label,
                    "pkg": f"{v.get('PkgName')} {v.get('InstalledVersion')}",
                    "id": v.get("VulnerabilityID"), "sev": (v.get("Severity") or "UNKNOWN").upper(),
                    "fixed": "" if latest else v.get("FixedVersion") or "", "title": (v.get("Title") or "")[:120],
                })
    p = OUT / "trivy-config.json"
    if p.exists():
        d = json.loads(p.read_text() or "{}")
        for r in d.get("Results") or []:
            for m in r.get("Misconfigurations") or []:
                if m.get("Status") != "FAIL":
                    continue
                res.append({
                    "key": f"cfg|{r.get('Target')}|{m.get('ID')}",
                    "kind": "config", "where": r.get("Target"), "pkg": "Dockerfile",
                    "id": m.get("ID"), "sev": (m.get("Severity") or "UNKNOWN").upper(),
                    "fixed": (m.get("Resolution") or "")[:100], "title": (m.get("Title") or "")[:120],
                })
    res = [f for f in res if not (f["kind"] == "image" and covered_by_build(f["where"], labels))]
    return wait_upstream(res, fresh) + eol


FRESH = ": fresh "


def wait_upstream(res, fresh):
    """Знахідка прибитого образу, яку має й свіжа збірка того ж тегу, — не наша дія: перепін нічого
    не дасть, чекаємо перезбірки upstream. Тому вона йде як «без виправлення» (`fixed` порожній):
    під ONLY_FIXABLE мовчить, а щойно свіжа збірка її закриє — зʼявиться новою з порадою перепіну."""
    for f in res:
        if f["kind"] == "image" and (f["pkg"].split(" ")[0], f["id"]) in fresh.get(f["where"], ()):
            f["fixed"] = ""
    return res


def keep(f):
    if SEV_ORDER.get(f["sev"], 0) < SEV_ORDER.get(MIN_SEV, 2):
        return False
    if ONLY_FIXABLE and f["kind"] in ("dep", "image") and not f["fixed"]:
        return False
    return True


def vkey(v):
    out = []
    for part in v.replace("-", ".").split("."):
        out.append((0, int(part)) if part.isdigit() else (1, part))
    return out


def pick_fix(fixed, installed):
    """Найменша версія-фікс, вища за встановлену, тобто фікс у тій самій гілці (vite 8.2.1 → 8.2.4,
    а не 8.1.6). Якщо вищої немає, повертає три найвищі, відсортовані як версії, а не як рядки."""
    s = sorted(fixed, key=vkey)
    above = [f for f in s if vkey(f) > vkey(installed)] if installed else []
    return above[0] if above else ", ".join(s[-3:])


SEV_UA = {"CRITICAL": "критичні", "HIGH": "високі", "MEDIUM": "середні", "LOW": "низькі"}
DIGEST = re.compile(r"@sha256:[0-9a-f]+")


def norm(s):
    """Без digest образу: інакше після кожного оновлення образу ті самі CVE стають і «новими», і «закритими»."""
    return DIGEST.sub("", s or "")


def sev_counts(fs):
    c = {}
    for f in fs:
        c[f["sev"]] = c.get(f["sev"], 0) + 1
    return " ".join(f"{SEV_ICON[s]}{c[s]}" for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW") if s in c)


def action(where, kind, fs):
    """(файл проєкту, що зробити) для групи знахідок одного місця."""
    e = html.escape
    file, _, what = where.partition(": ")
    file = file.removeprefix("./")
    if kind == "eol":
        return file, f"{e(fs[0]['pkg'])} більше не отримує оновлень безпеки → перейти на новішу версію образу"
    if kind == "config":
        return file, "Виправити: " + e("; ".join(dict.fromkeys(f["title"] for f in fs))[:200])
    if kind == "dep":
        best = {}
        for f in fs:
            name = f["pkg"].split(" ")[0]
            v = f["fixed"].split(",")[-1].strip()
            if name not in best or vkey(v) > vkey(best[name]):
                best[name] = v
        return file, "Оновити: " + ", ".join(f"{e(n)} → <b>{e(v)}</b>" for n, v in sorted(best.items()))
    if what.startswith("image "):
        return file, f"Оновити образ <code>{e(what[6:])}</code> до свіжої збірки (pull / новий digest) і перезапустити"
    if what.startswith("FROM "):
        return file, f"Оновити базовий образ <code>{e(what[5:])}</code> (новіший тег або build --pull)"
    return file.removesuffix(BUILT), "Перезібрати образ на свіжій базі (docker build --pull)"


def todo(current, new_keys):
    """Пункти «що зробити»: лише знахідки з виправленням, згруповані за місцем у проєкті, найважливіші першими."""
    groups = {}
    for f in current:
        if f["kind"] in ("dep", "image") and not f["fixed"]:
            continue
        groups.setdefault((f["where"], f["kind"]), []).append(f)
    items = []
    for (where, kind), fs in groups.items():
        file, what = action(where, kind, fs)
        rank = (max(SEV_ORDER.get(f["sev"], 0) for f in fs), len(fs))
        fresh = " 🆕" if any(f["key"] in new_keys for f in fs) else ""
        items.append((rank, f"<b>{html.escape(file)}</b>{fresh}  {sev_counts(fs)}\n    {what}"))
    return [t for _, t in sorted(items, key=lambda x: x[0], reverse=True)]


def telegram_text(current, new, resolved, new_errors, first_run):
    e = html.escape
    actionable = [f for f in current if f["kind"] not in ("dep", "image") or f["fixed"]]
    worst = max((SEV_ORDER.get(f["sev"], 0) for f in actionable), default=0)
    if not current:
        status = "✅ вразливостей не знайдено"
    elif not actionable:
        status = "🟢 дій не потрібно"
    elif worst >= SEV_ORDER["HIGH"]:
        status = "🔴 потрібна дія"
    else:
        status = "🟡 варто оновити"
    lines = [f"🛡 <b>{e(REPO.split('/')[-1])}</b> — {status}"]
    if current:
        c = {}
        for f in current:
            c[f["sev"]] = c.get(f["sev"], 0) + 1
        lines.append("Відкрито: " + " · ".join(f"{SEV_UA[s]} {c[s]}" for s in SEV_UA if s in c))
        if not first_run:
            lines.append(f"З минулого запуску: нових {len(new)}, закрито {len(resolved)}")
    items = todo(current, {f["key"] for f in new})
    if items:
        lines += ["", "<b>Що зробити:</b>"]
        lines += [f"{i}. {t}" for i, t in enumerate(items[:15], 1)]
        if len(items) > 15:
            lines.append(f"… і ще {len(items) - 15} місць — у звіті запуску")
    waiting = sum(1 for f in current if f["kind"] in ("dep", "image") and not f["fixed"])
    if waiting:
        lines += ["", f"⏳ Ще {waiting} без виправлення від розробників — поки нічого робити, стежимо"]
    if new_errors:
        lines += ["", "⚠️ <b>Не вдалося перевірити:</b>"]
        lines += ["• " + e(x[:200]) for x in new_errors[:10]]
    return "\n".join(lines)


def send(text):
    token, chat = os.environ.get("TELEGRAM_BOT_TOKEN"), os.environ.get("TELEGRAM_CHAT_ID")
    if not (token and chat):
        print("::warning::TELEGRAM_BOT_TOKEN/TELEGRAM_CHAT_ID не задані — повідомлення не надіслано")
        return
    # Telegram обмежує повідомлення 4096 символами — ділимо по рядках
    chunks, cur = [], ""
    for line in text.split("\n"):
        if len(cur) + len(line) + 1 > 3900:
            chunks.append(cur)
            cur = ""
        cur += line + "\n"
    chunks.append(cur)
    for c in chunks:
        params = {"chat_id": chat, "text": c, "parse_mode": "HTML", "disable_web_page_preview": "true"}
        if os.environ.get("TELEGRAM_THREAD_ID"):  # гілка (topic) у групі-форумі
            params["message_thread_id"] = os.environ["TELEGRAM_THREAD_ID"]
        body = urllib.parse.urlencode(params).encode()
        try:
            urllib.request.urlopen(f"https://api.telegram.org/bot{token}/sendMessage", body, timeout=30).read()
        except Exception as ex:  # не валимо job через Telegram
            print(f"::warning::Telegram: {ex}")


def main():
    findings = [f for f in osv_findings() + trivy_findings() if keep(f)]
    current = {f["key"]: f for f in findings}
    first_run = not STATE_FILE.exists()
    prev = {} if first_run else {norm(k): v for k, v in json.loads(STATE_FILE.read_text() or "{}").items()}
    prev_errors = set(prev.pop("_errors", []))
    new = [f for k, f in current.items() if k not in prev]
    resolved = [f for k, f in prev.items() if k not in current]
    new.sort(key=lambda f: -SEV_ORDER.get(f["sev"], 0))

    errors = (OUT / "errors.txt").read_text().strip().splitlines() if (OUT / "errors.txt").exists() else []

    # людський звіт: report.md + findings.json у OUT (потрапляють в артефакт) і той самий текст у Summary запуску
    md = [f"## Security scan: {len(current)} знахідок (нових: {len(new)}, закрито: {len(resolved)})\n\n"]
    if current:
        md.append("| Рівень | ID | Пакет | Виправлення | Де |\n|---|---|---|---|---|\n")
        for f in sorted(current.values(), key=lambda f: -SEV_ORDER.get(f["sev"], 0)):
            md.append(f"| {f['sev']} | {f['id']} | {f['pkg']} | {f['fixed'] or '—'} | {f['where']} |\n")
    if errors:
        md.append("\n**Помилки сканування:** " + "; ".join(errors) + "\n")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "report.md").write_text("".join(md), encoding="utf-8")
    (OUT / "findings.json").write_text(json.dumps(
        {"new": [f["key"] for f in new], "resolved": [f["key"] for f in resolved], "findings": list(current.values())},
        ensure_ascii=False, indent=1), encoding="utf-8")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as s:
            s.write("".join(md))

    # Telegram — лише якщо є що сказати
    new_errors = [x for x in errors if x not in prev_errors]
    if NOTIFY and (new or resolved or new_errors):
        send(telegram_text(list(current.values()), new, resolved, new_errors, first_run))

    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(json.dumps({**current, "_errors": errors}, ensure_ascii=False))
    print(f"знахідок: {len(current)}, нових: {len(new)}, закрито: {len(resolved)}, помилок: {len(errors)}")

    if FAIL_ON in SEV_ORDER and any(SEV_ORDER.get(f["sev"], 0) >= SEV_ORDER[FAIL_ON] for f in new):
        sys.exit(1)


if __name__ == "__main__":
    main()
