"""Fontes defensivas locais. Não carrega plugins do projeto."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from monitoring import check


def tool(name, args):
    executable = shutil.which(name)
    if not executable:
        raise ValueError(name + " ausente")
    with tempfile.TemporaryDirectory() as tmp:
        env = {k: os.environ[k] for k in ("HOME", "PATH", "TRIVY_CACHE_DIR", "SystemRoot", "TEMP", "TMP") if k in os.environ}
        env.update(GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        result = subprocess.run([str(Path(executable).resolve()), *args], cwd=tmp, env=env,
                                check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=600)
        return json.loads(result.stdout)


def history(root, add):
    check((root / ".git").exists())
    shallow = subprocess.run(["git", "-C", str(root), "rev-parse", "--is-shallow-repository"],
                             capture_output=True, check=True, timeout=15)
    check(shallow.stdout.strip() == b"false")
    rows = tool("gitleaks", ["git", "--no-banner", "--redact", "--exit-code", "0",
                             "--report-format", "json", "--report-path", "-", "--log-opts=--all", str(root)])
    check(isinstance(rows, list))
    for row in rows:
        add("HISTORY-" + row["RuleID"], "HIGH", row["File"], row["StartLine"],
            "Possível segredo em " + row["Commit"][:12], "Revogue o segredo e reveja o histórico compartilhado.")
    return len(rows)


def trivy(root):
    return tool("trivy", ["fs", "--offline-scan", "--skip-db-update", "--skip-java-db-update",
                           "--skip-check-update", "--skip-version-check", "--scanners", "vuln,misconfig",
                           "--format", "json", "--quiet", str(root)])


def dependencies(report, kev, add):
    check(report["SchemaVersion"] == 2 and isinstance(report["Results"], list))
    scanned = 0
    for result in report["Results"]:
        target = result["Target"]
        if result.get("Class") in {"os-pkgs", "lang-pkgs", "config"}:
            scanned += 1
        for item in result.get("Vulnerabilities") or []:
            ident = item["VulnerabilityID"]
            known = ident.upper() in kev
            level = "CRITICAL" if known else item["Severity"]
            fix = item.get("FixedVersion") or "consulte o fornecedor"
            issue = f"{item['PkgName']} {item['InstalledVersion']} · {ident}"
            add("SCA-" + ident, level, target, 1, issue + (" · CISA KEV" if known else ""),
                "Versão corrigida · " + fix)
        for item in result.get("Misconfigurations") or []:
            if item.get("Status", "FAIL") != "FAIL":
                continue
            add("IAC-" + item["ID"], item["Severity"], target, item.get("CauseMetadata", {}).get("StartLine", 1),
                item["Title"], item.get("Resolution") or "Revise o manifesto.")
    return scanned


def pipeline(root, add):
    root = root.resolve()
    workflows = root / ".github" / "workflows"
    total = 0
    for path in workflows.glob("*.y*ml"):
        if not path.is_file() or root not in path.resolve().parents or path.stat().st_size > 1500000:
            continue
        total += 1
        for n, line in enumerate(path.read_text(encoding="utf8").splitlines(), 1):
            match = re.match(r"^\s*(?:-\s*)?uses:\s*['\"]?([^\s#'\"]+)", line)
            if match and not match[1].startswith("./") and not re.search(r"(@[0-9a-f]{40}|@sha256:[0-9a-f]{64})$", match[1], re.I):
                add("CI-PIN", "MEDIUM", str(path.relative_to(root)), n, "Ação externa sem versão imutável",
                    "Fixe o hash de uma versão revisada.")
            if re.match(r"^\s*permissions:\s*['\"]?write-all\b", line):
                add("CI-WRITE", "HIGH", str(path.relative_to(root)), n, "Permissões amplas no workflow",
                    "Limite as permissões de cada tarefa.")
    return total
