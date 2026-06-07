import argparse
import json
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path

import yaml


APP_NAME = "AUDITOR_LOCAL V1"
SEVERITY_ORDER = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


def load_config(config_path: Path) -> dict:
    if not config_path.exists():
        raise FileNotFoundError(f"config.yaml nao encontrado em: {config_path}")

    with config_path.open("r", encoding="utf-8") as file:
        config = yaml.safe_load(file) or {}

    required_paths = [
        ("tools", "gitleaks"),
        ("tools", "semgrep"),
        ("tools", "bandit"),
        ("semgrep", "rulesets"),
        ("output", "reports_dir"),
        ("output", "raw_outputs_dir"),
        ("block_on",),
    ]
    for path in required_paths:
        current = config
        for key in path:
            if not isinstance(current, dict) or key not in current:
                joined = ".".join(path)
                raise ValueError(f"Campo obrigatorio ausente no config.yaml: {joined}")
            current = current[key]

    if not isinstance(config["semgrep"]["rulesets"], list) or not config["semgrep"]["rulesets"]:
        raise ValueError("semgrep.rulesets deve ser uma lista nao vazia")

    if not isinstance(config["block_on"], list):
        raise ValueError("block_on deve ser uma lista")

    return config


def resolve_tool(tool_value: str, base_dir: Path) -> str:
    tool_path = Path(tool_value)
    if not tool_path.is_absolute():
        candidate = base_dir / tool_path
        if candidate.exists():
            return str(candidate)
    return tool_value


def check_tool(name: str, command: str) -> tuple[bool, str]:
    candidate = Path(command)
    if candidate.exists():
        return True, str(candidate)

    found = shutil.which(command)
    if found:
        return True, found

    return False, command


def run(command: list[str], timeout: int = 1800) -> subprocess.CompletedProcess:
    return subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def write_json(path: Path, content) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as file:
        json.dump(content, file, ensure_ascii=False, indent=2)


def read_json(path: Path):
    if not path.exists() or path.stat().st_size == 0:
        return None
    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


def output_payload(process: subprocess.CompletedProcess):
    stdout = process.stdout.strip()
    stderr = process.stderr.strip()

    if stdout:
        try:
            return json.loads(stdout)
        except json.JSONDecodeError:
            pass

    return {
        "returncode": process.returncode,
        "stdout": stdout,
        "stderr": stderr,
    }


def run_gitleaks(tool: str, project_dir: Path, output_path: Path) -> dict:
    command = [
        tool,
        "detect",
        "--source",
        str(project_dir),
        "--report-format",
        "json",
        "--no-banner",
    ]
    process = run(command)
    payload = output_payload(process)
    write_json(output_path, payload)
    return {"name": "Gitleaks", "returncode": process.returncode, "output": output_path}


def run_semgrep(tool: str, rulesets: list[str], project_dir: Path, output_path: Path) -> dict:
    command = [tool, "scan", "--json", "--quiet"]
    for ruleset in rulesets:
        command.extend(["--config", ruleset])
    command.append(str(project_dir))

    process = run(command)
    payload = output_payload(process)
    write_json(output_path, payload)
    return {"name": "Semgrep", "returncode": process.returncode, "output": output_path}


def run_bandit(tool: str, project_dir: Path, output_path: Path) -> dict:
    command = [tool, "-r", str(project_dir), "-f", "json"]
    process = run(command)
    payload = output_payload(process)
    write_json(output_path, payload)
    return {"name": "Bandit", "returncode": process.returncode, "output": output_path}


def normalize_gitleaks(path: Path) -> list[dict]:
    data = read_json(path)
    if not isinstance(data, list):
        return []

    findings = []
    for item in data:
        if not isinstance(item, dict):
            continue
        findings.append(
            {
                "tool": "Gitleaks",
                "severity": "CRITICAL",
                "title": item.get("Description") or item.get("RuleID") or "Possivel segredo exposto",
                "file": item.get("File", ""),
                "line": item.get("StartLine", ""),
            }
        )
    return findings


def normalize_semgrep(path: Path) -> list[dict]:
    data = read_json(path)
    if not isinstance(data, dict):
        return []

    findings = []
    for item in data.get("results", []):
        if not isinstance(item, dict):
            continue
        extra = item.get("extra", {}) or {}
        metadata = extra.get("metadata", {}) or {}
        severity = str(extra.get("severity") or metadata.get("impact") or "MEDIUM").upper()
        if severity not in SEVERITY_ORDER:
            severity = "MEDIUM"
        findings.append(
            {
                "tool": "Semgrep",
                "severity": severity,
                "title": extra.get("message") or item.get("check_id") or "Achado Semgrep",
                "file": item.get("path", ""),
                "line": (item.get("start") or {}).get("line", ""),
            }
        )
    return findings


def normalize_bandit(path: Path) -> list[dict]:
    data = read_json(path)
    if not isinstance(data, dict):
        return []

    findings = []
    for item in data.get("results", []):
        if not isinstance(item, dict):
            continue
        severity = str(item.get("issue_severity") or "LOW").upper()
        if severity not in SEVERITY_ORDER:
            severity = "LOW"
        findings.append(
            {
                "tool": "Bandit",
                "severity": severity,
                "title": item.get("issue_text") or item.get("test_name") or "Achado Bandit",
                "file": item.get("filename", ""),
                "line": item.get("line_number", ""),
            }
        )
    return findings


def classify_risk(findings: list[dict]) -> str:
    if not findings:
        return "LIMPO"

    highest = max(SEVERITY_ORDER.get(item["severity"], 0) for item in findings)
    for severity, value in SEVERITY_ORDER.items():
        if value == highest:
            return severity
    return "MEDIUM"


def verdict(risk: str, block_on: list[str]) -> str:
    if risk in {item.upper() for item in block_on}:
        return "REPROVADO"
    return "APROVADO"


def gerar_relatorio_md(
    report_path: Path,
    project_dir: Path,
    tool_results: list[dict],
    findings: list[dict],
    risk: str,
    final_verdict: str,
) -> None:
    report_path.parent.mkdir(parents=True, exist_ok=True)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    lines = [
        "# Relatorio AUDITOR_LOCAL V1",
        "",
        f"- Projeto analisado: `{project_dir}`",
        f"- Gerado em: {now}",
        f"- Risco geral: **{risk}**",
        f"- Veredicto: **{final_verdict}**",
        "",
        "## Ferramentas",
        "",
    ]

    for result in tool_results:
        status = "OK" if result["returncode"] in (0, 1) else "ERRO"
        lines.append(f"- {result['name']}: {status} (`{result['output']}`)")

    lines.extend(["", "## Achados", ""])

    if not findings:
        lines.append("Nenhum achado normalizado foi identificado.")
    else:
        lines.append("| Severidade | Ferramenta | Arquivo | Linha | Descricao |")
        lines.append("|---|---|---|---:|---|")
        for item in sorted(findings, key=lambda x: SEVERITY_ORDER.get(x["severity"], 0), reverse=True):
            title = str(item["title"]).replace("|", "\\|").replace("\n", " ")
            lines.append(
                f"| {item['severity']} | {item['tool']} | `{item['file']}` | {item['line']} | {title} |"
            )

    report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Auditor local V1 com Gitleaks, Semgrep e Bandit.")
    parser.add_argument("project_path", help="Caminho do projeto que sera analisado")
    parser.add_argument("--config", default="config.yaml", help="Caminho do config.yaml")
    args = parser.parse_args()

    base_dir = Path(__file__).resolve().parent
    project_dir = Path(args.project_path).resolve()
    config_path = Path(args.config)
    if not config_path.is_absolute():
        config_path = base_dir / config_path

    if not project_dir.exists() or not project_dir.is_dir():
        print(f"Projeto invalido: {project_dir}", file=sys.stderr)
        return 2

    config = load_config(config_path)
    reports_dir = base_dir / config["output"]["reports_dir"]
    raw_dir = base_dir / config["output"]["raw_outputs_dir"]
    reports_dir.mkdir(parents=True, exist_ok=True)
    raw_dir.mkdir(parents=True, exist_ok=True)

    tools = {
        "Gitleaks": resolve_tool(config["tools"]["gitleaks"], base_dir),
        "Semgrep": resolve_tool(config["tools"]["semgrep"], base_dir),
        "Bandit": resolve_tool(config["tools"]["bandit"], base_dir),
    }

    print("=" * 55)
    print(f"  {APP_NAME}")
    print(f"  Projeto : {project_dir}")
    print("=" * 55)
    print("\nVerificando ferramentas:")

    resolved_tools = {}
    missing = []
    for name, command in tools.items():
        ok, resolved = check_tool(name, command)
        resolved_tools[name] = resolved
        print(f"  [{'OK' if ok else 'ERRO'}] {name}")
        if not ok:
            missing.append(f"{name}: {command}")

    if missing:
        print("\nFerramentas ausentes:", file=sys.stderr)
        for item in missing:
            print(f"  - {item}", file=sys.stderr)
        return 3

    print("\n[1/3] Rodando Gitleaks...")
    gitleaks_result = run_gitleaks(resolved_tools["Gitleaks"], project_dir, raw_dir / "gitleaks.json")

    print("[2/3] Rodando Semgrep...")
    semgrep_result = run_semgrep(
        resolved_tools["Semgrep"],
        config["semgrep"]["rulesets"],
        project_dir,
        raw_dir / "semgrep.json",
    )

    print("[3/3] Rodando Bandit...")
    bandit_result = run_bandit(resolved_tools["Bandit"], project_dir, raw_dir / "bandit.json")

    findings = []
    findings.extend(normalize_gitleaks(raw_dir / "gitleaks.json"))
    findings.extend(normalize_semgrep(raw_dir / "semgrep.json"))
    findings.extend(normalize_bandit(raw_dir / "bandit.json"))

    risk = classify_risk(findings)
    final_verdict = verdict(risk, config["block_on"])

    print("\nGerando relatorio...")
    gerar_relatorio_md(
        reports_dir / "relatorio.md",
        project_dir,
        [gitleaks_result, semgrep_result, bandit_result],
        findings,
        risk,
        final_verdict,
    )

    print(f"\n  Risco geral : {risk}")
    print(f"  Veredicto   : {final_verdict}")
    print("=" * 55)

    return 1 if final_verdict == "REPROVADO" else 0


if __name__ == "__main__":
    raise SystemExit(main())
