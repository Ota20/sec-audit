"""Sec Audit · relatório integrado de fontes locais."""
import argparse
from collections import Counter
from datetime import datetime, timezone, timedelta
from hashlib import sha256
import re
from html import escape
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

import monitoring as mon
import sources
import privacy_flow

LEVELS = ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL")
spec = importlib.util.spec_from_file_location("scanner", Path(__file__).with_name("sec-audit.py"))
scanner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scanner)


def load(path):
    mon.check(path.is_file() and path.stat().st_size <= 128_000_000)
    return json.loads(path.read_text(encoding="utf8"))


def write(path, value):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, encoding="utf8", delete=False) as f:
        f.write(value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, separators=(",", ":")))
    os.replace(f.name, path)


def panel(report):
    def table(head, rows):
        return ("<table><thead><tr>" + "".join("<th>" + escape(c) + "</th>" for c in head)
                + "</tr></thead><tbody>" + "".join("<tr>" + "".join("<td>" + escape(str(c)) + "</td>"
                for c in row) + "</tr>" for row in rows) + "</tbody></table>")
    return """<!doctype html><html lang="pt-BR"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none';style-src 'unsafe-inline'">
<title>Sec Audit · Relatório local</title><style>
body{font:16px/1.5 system-ui;background:#f3f7f8;color:#102738;margin:24px auto;padding:0 16px;max-width:1200px}
table{background:white;border-collapse:collapse;width:100%;display:block;overflow:auto}
td,th{padding:8px 16px;border-bottom:1px solid #dae4e7;text-align:left;overflow-wrap:anywhere}
th{background:#102738;color:white}h2{margin-top:32px;color:#006956}strong{color:#a53528}
</style><h1>Sec Audit · Relatório local</h1>""" + escape(report["time"]) + (
        f"<p><strong>{report['blocking']} alertas acima ou no limite</strong> · "
        f"{len(report['findings'])} no total · {report['suppressed']} suprimidos · {report['skipped']} arquivos pulados</p>"
        + "<h2>Cobertura</h2>" + table(["Fonte", "Resultado"], report["coverage"].items())
        + "<h2>Alertas</h2>" + table(["Nível", "Regra", "Local", "Problema", "Ação", "Responsável", "Prazo", "Estado", "ID"],
        ([f["severity"], f["rule"], f["target"] + " · " + str(f["line"]), f["issue"], f["fix"], f["owner"], f["due"], f["status"], f["id"]]
         for f in report["findings"]))
        + "<h2>Últimas execuções</h2>" + table(["Data UTC", "Alertas", "Bloqueios", "Fontes com falha"],
        reversed(report["history"])) + "</html>")


def audit(a):
    root, out = a.cwd.resolve(), a.out.resolve()
    mon.check(root.is_dir() and out != root and root not in out.parents)
    out.mkdir(parents=True, mode=0o700, exist_ok=True)
    statefile = out / "state.json"
    project = sha256(str(root).encode()).hexdigest()
    state = load(statefile) if statefile.exists() else {
        "project": project, "thresholds": dict(mon.DEFAULTS), "open": {}, "history": []}
    mon.check(state["project"] == project and state["thresholds"].keys() == mon.DEFAULTS.keys())
    state.setdefault("names", [])
    if a.rollback:
        state["thresholds"], state["names"] = state.pop("snapshot")
    for k, v in state["thresholds"].items():
        mon.check(mon.DEFAULTS[k] // 4 <= mon.count(v) <= mon.DEFAULTS[k])
    coverage = dict.fromkeys(("history", "trivy", "kev", "inventory", "events", "calibration"), "não solicitado")
    before = [state["thresholds"], state["names"]]
    if a.learn:
        state["names"] = privacy_flow.learn(load(a.learn), state["names"])
    if a.auto:
        coverage["calibration"] = mon.calibrate(load(a.auto), state)
    if before != [state["thresholds"], state["names"]]:
        state["snapshot"] = before
    coverage["custom_fields"] = len(state["names"])
    if a.rollback:
        coverage["calibration"] = "revertida"
    now = datetime.now(timezone.utc).replace(microsecond=0)
    findings, failures = [], []
    tickets = load(a.tickets) if a.tickets else {}
    mon.check(isinstance(tickets, dict))

    def add(rule, level, target, line, issue, fix):
        mon.check(level in LEVELS and all(isinstance(v, str) for v in (rule, target, issue, fix)))
        ident = sha256(json.dumps([rule, target, line, issue]).encode()).hexdigest()[:20]
        ticket = tickets.get(ident, {})
        mon.check(isinstance(ticket, dict) and all(isinstance(v, str) for v in ticket.values()))
        if "due" in ticket:
            datetime.strptime(ticket["due"], "%Y-%m-%d")
        start = state["open"].get(ident, now.date().isoformat())
        due = datetime.fromisoformat(start) + timedelta(days=(30, 30, 14, 7, 1)[LEVELS.index(level)])
        findings.append(dict(id=ident, rule=rule, severity=level, target=target, line=line, issue=issue, fix=fix,
                             first_seen=start, owner=ticket.get("owner", "pendente"),
                             due=ticket.get("due", due.date().isoformat()), status=ticket.get("status", "aberto")))

    def source(key, fn):
        start = len(findings)
        try:
            coverage[key] = fn()
        except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as exc:
            del findings[start:]
            failures.append(key)
            coverage[key] = "falha · " + type(exc).__name__

    scanner._cache_pacote.clear()
    scanner._cache_projeto.clear()
    details = {}
    for f in scanner.run_heuristic_pentest(str(root), details):
        add(f["rule_id"], f["severity"], f["file"], f["line"], f["issue"], f["remediation"])
    coverage["code"] = str(details["files_scanned"]) + " arquivos listados"
    files, _ = scanner.listar_arquivos(str(root))
    analyzed = 0
    for path, rel, _ in files:
        if rel.endswith(".py") and os.path.getsize(path) <= scanner.TAMANHO_COMPLETO:
            text, _ = scanner._ler(path, scanner.TAMANHO_COMPLETO)
            if text is not None:
                analyzed += 1
                for line in sorted(privacy_flow.leaks(text, state["names"])):
                    add("LOG-SENSITIVE", "HIGH", rel, line, "Possível dado sensível no log",
                        "Registre apenas identificadores não sensíveis.")
    coverage["python_flow"] = analyzed
    coverage["pipeline"] = str(sources.pipeline(root, add)) + " workflows"
    if a.history:
        source("history", lambda: str(sources.history(root, add)) + " alertas do Gitleaks")
    kev = set()
    if a.kev:
        def catalog():
            data = load(a.kev)
            ids = {item["cveID"].upper() for item in data["vulnerabilities"]}
            mon.check(ids and len(ids) == data["count"])
            kev.update(ids)
            return f"{len(ids)} registros · {data.get('catalogVersion', 'sem versão')}"
        source("kev", catalog)
    if a.trivy or a.trivy_json:
        def inspect():
            count = sources.dependencies(load(a.trivy_json) if a.trivy_json else sources.trivy(root), kev, add)
            mon.check(count)
            return f"{count} alvos no relatório"
        source("trivy", inspect)
    if a.inventory:
        def assets():
            data = load(a.inventory)
            mon.inventory(data, add)
            return f"{len(data)} ativos declarados"
        source("inventory", assets)
    if a.events:
        def logs():
            mon.check(a.events.is_file() and a.events.stat().st_size <= 128_000_000)
            with a.events.open(encoding="utf8") as lines:
                mon.events(lines, state["thresholds"], add)
            return "lote agregado por minuto"
        source("events", logs)
    findings.sort(key=lambda f: -LEVELS.index(f["severity"]))
    if a.restore:
        def restore():
            digest = sha256()
            mon.check(a.restore.is_file() and re.fullmatch(r"[0-9a-f]{64}", a.expected))
            with a.restore.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1048576), b""):
                    digest.update(chunk)
            if digest.hexdigest() != a.expected:
                add("RESTORE-HASH", "CRITICAL", "restauração", 1, "Arquivo restaurado diverge do original",
                    "Confira a origem da cópia e repita a restauração em ambiente isolado.")
                return "integridade divergente"
            return "SHA-256 confere"
        source("restore", restore)
    if a.ai and findings:
        def advice():
            # Envia apenas categorias fixas e níveis, sem dados do alvo.
            batch = []
            for f in findings[:30]:
                category = f["rule"].split("-")[0]
                batch.append(dict(rule_id=category, severity=f["severity"], file="", line=0,
                                  issue="Recomende controles preventivos para esta categoria.", snippet=""))
            rows, error = scanner.ask_ai_remediation(batch, "", scanner.load_keys())
            if error:
                raise ValueError(error)
            for f, row in zip(findings, rows):
                if "ai_triage" in row:
                    f["advice"] = row["ai_triage"]["comment"]
            n = sum("advice" in f for f in findings)
            mon.check(n)
            return f"{n} comentários"
        source("ai", advice)
    blocking = sum(LEVELS.index(f["severity"]) >= LEVELS.index(a.fail_on) for f in findings)
    current = {f["id"]: f["first_seen"] for f in findings}
    if not failures:
        state["open"] = current
    elif a.learn or a.rollback or a.auto:
        coverage["state"] = "alteração não persistida"
    state["history"] = (state["history"] + [[now.isoformat(), len(findings), blocking, len(failures)]])[-90:]
    report = dict(version=scanner.VERSAO, time=now.isoformat(), findings=findings, coverage=coverage,
                  failures=failures, blocking=blocking, history=state["history"], thresholds=state["thresholds"],
                  skipped=len(details["skipped"]), suppressed=len(details["suppressed"]), limits=details["not_covered"])
    write(out / "report.html", panel(report))
    write(out / "report.json", report)
    if not failures:
        write(statefile, state)
    print(json.dumps(dict(blocking=blocking, levels=dict(Counter(f["severity"] for f in findings)),
                          failures=failures, coverage=coverage), ensure_ascii=True), flush=True)
    return 2 if failures else int(blocking > 0)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--cwd", type=Path, default=Path.cwd())
    p.add_argument("--out", type=Path, required=True, help="pasta privada fora do projeto")
    for name in ("events", "inventory", "tickets", "kev"):
        p.add_argument("--" + name, type=Path)
    p.add_argument("--restore", type=Path, help="arquivo já restaurado em ambiente isolado")
    p.add_argument("--expected", help="SHA-256 de referência")
    p.add_argument("--ai", action="store_true", help="consulta externa por categoria e severidade")
    p.add_argument("--history", action="store_true")
    t = p.add_mutually_exclusive_group()
    t.add_argument("--trivy", action="store_true")
    t.add_argument("--trivy-json", type=Path)
    g = p.add_mutually_exclusive_group()
    g.add_argument("--auto", type=Path, help="amostras rotuladas para calibração automática")
    p.add_argument("--learn", type=Path, help="exemplos rotulados de campos sensíveis")
    g.add_argument("--rollback", action="store_true")
    p.add_argument("--fail-on", choices=LEVELS, default="HIGH")
    p.add_argument("--watch", type=int, help="intervalo em segundos, mínimo 60")
    a = p.parse_args()
    if bool(a.restore) != bool(a.expected):
        p.error("combine --restore e --expected")
    if a.ai and a.watch:
        p.error("triagem externa indisponível no modo contínuo")
    if a.rollback and a.learn:
        p.error("--rollback não aceita --learn")
    if a.watch is not None and (a.watch < 60 or a.rollback):
        p.error("intervalo mínimo de 60 segundos, sem --rollback")
    if a.kev and not (a.trivy or a.trivy_json):
        p.error("--kev exige --trivy ou --trivy-json")
    while True:
        try:
            result = audit(a)
        except (OSError, ValueError, KeyError, AttributeError, TypeError, OverflowError) as exc:
            print("Confira as entradas e o estado local · " + type(exc).__name__, file=sys.stderr)
            result = 2
        if not a.watch:
            return result
        time.sleep(a.watch)


if __name__ == "__main__":
    sys.exit(main())
