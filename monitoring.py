"""Calibração local de contagens por minuto e controles declarativos."""
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
import json

DEFAULTS = {"login_failed": 20, "requests": 10000, "server_error": 100}
FIXED = {"privilege_change", "integrity_change", "ddos_alert", "backup_failure"}


def check(condition):
    if not condition:
        raise ValueError("entrada incompatível")


def count(value):
    check(type(value) is int and 0 < value <= 10**12)
    return value


def date(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    check(parsed.tzinfo is not None)
    return parsed.astimezone(timezone.utc)


def calibrate(samples, state):
    """Só promove se recuperar alertas sem perder acertos nem criar falsos positivos."""
    check(isinstance(samples, list) and samples)
    groups = {}
    seen = set()
    for row in samples:
        kind, split, label = row["type"], row["split"], row["alert"]
        check(kind in DEFAULTS and split in ("train", "test") and type(label) is bool)
        value = count(row["count"])
        check((kind, value) not in seen)
        seen.add((kind, value))
        groups.setdefault(kind, {"train": [], "test": []})[split].append((value, label))
    fingerprint = sha256(json.dumps(samples, sort_keys=True).encode()).hexdigest()
    if state.get("batch") == fingerprint:
        return "lote já processado"
    proposed = dict(state["thresholds"])
    for kind, data in groups.items():
        for rows in data.values():
            check(sum(y for x, y in rows) >= 5 and sum(not y for x, y in rows) >= 5)
        old = proposed[kind]
        candidate = min(old, min(x for x, y in data["train"] if y))
        if candidate < max(1, DEFAULTS[kind] // 4):
            continue
        if all(not any(x >= candidate and x < old and not y for x, y in rows)
               and any(candidate <= x < old and y for x, y in rows) for rows in data.values()):
            proposed[kind] = candidate
    state["batch"] = fingerprint
    if proposed == state["thresholds"]:
        return "sem ganho validado"
    state["thresholds"] = proposed
    return "calibração aplicada"


def events(lines, thresholds, add):
    totals = Counter()
    for line in lines:
        row = json.loads(line)
        if "EdgeStartTimestamp" in row:
            stamp = row["EdgeStartTimestamp"]
            if type(stamp) is int:
                stamp = datetime.fromtimestamp(stamp / 1_000_000_000, timezone.utc)
            else:
                stamp = date(stamp)
            stamp = stamp.replace(second=0, microsecond=0)
            totals[stamp, "requests"] += 1
            status = row["EdgeResponseStatus"]
            check(type(status) is int and 0 <= status <= 599)
            if 500 <= status <= 599:
                totals[stamp, "server_error"] += 1
            continue
        kind = row["type"]
        check(kind in DEFAULTS or kind in FIXED)
        stamp = date(row["time"]).replace(second=0, microsecond=0)
        totals[stamp, kind] += count(row.get("count", 1))
    check(totals)
    for (stamp, kind), value in sorted(totals.items()):
        limit = thresholds.get(kind, 1)
        if value >= limit:
            add("EVENT-" + kind, "HIGH", stamp.isoformat(), 1,
                f"{kind} · {value} em 1 min (limite {limit})",
                "Confira os registros do intervalo e siga o plano de resposta.")


def inventory(data, add):
    check(isinstance(data, list) and data)
    for asset in data:
        name = asset["name"]
        check(isinstance(name, str) and name.strip())
        def alert(rule, issue, action, level="HIGH"):
            add(rule, level, name, 1, issue, action)
        for key in ("approved_ports", "public_ports"):
            check(isinstance(asset[key], list) and all(count(p) <= 65535 for p in asset[key]))
        for port in sorted(set(asset["public_ports"]) - set(asset["approved_ports"])):
            alert("NET-PORT", f"Porta pública fora da política · {port}", "Revise a regra de rede com o responsável.")
        for key, issue, action in (
            ("mfa", "Conta administrativa sem segundo fator", "Exija autenticação multifator."),
            ("least_privilege", "Permissões excessivas", "Restrinja as permissões da identidade."),
            ("backup", "Backup ausente", "Configure cópias de segurança."),
            ("restore_tested", "Restauração sem teste", "Teste a restauração em ambiente isolado."),
            ("logging", "Logs de auditoria desativados", "Ative os registros e configure retenção."),
            ("response_plan", "Plano de resposta ausente", "Defina responsáveis e procedimentos.")):
            check(type(asset[key]) is bool)
            if not asset[key]:
                alert("CTRL-" + key, issue, action)
        if "web" in asset:
            site = asset["web"]
            check(type(site["tls_valid"]) is bool and type(site["days_left"]) is int)
            if not site["tls_valid"] or site["days_left"] <= 0:
                alert("WEB-TLS", "Certificado inválido ou vencido", "Corrija a cadeia de confiança e renove o certificado.")
            elif site["days_left"] <= 30:
                alert("WEB-EXPIRY", "Certificado perto do vencimento", "Confirme a renovação.", "MEDIUM")
            check(isinstance(site["headers"], list))
            names = {h.lower() for h in site["headers"]}
            for h in ("strict-transport-security", "content-security-policy", "x-content-type-options"):
                if h not in names:
                    alert("WEB-HEADER", "Cabeçalho ausente · " + h, "Revise os cabeçalhos da aplicação.", "MEDIUM")
            check(isinstance(site["session_cookies"], list))
            for flags in site["session_cookies"]:
                check(isinstance(flags, list))
                if not {"secure", "httponly", "samesite"} <= {flag.lower() for flag in flags}:
                    alert("WEB-COOKIE", "Cookie de sessão sem proteção completa", "Revise Secure, HttpOnly e SameSite.")
