# AUDITOR_LOCAL V1

Auditor local minimo para rodar tres verificacoes de seguranca em um projeto:

- Gitleaks para segredos, tokens e chaves privadas.
- Semgrep para SAST com rulesets explicitos.
- Bandit para seguranca em codigo Python.

## Estrutura

```text
AUDITOR_LOCAL/
+-- auditor.py
+-- config.yaml
+-- README.md
+-- reports/
+-- storage/
|   +-- raw_outputs/
+-- tools/
    +-- gitleaks.exe
```

## Instalar no Windows / PowerShell

```powershell
cd C:\Users\574201\AUDITOR_LOCAL
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install pyyaml semgrep bandit
```

Baixe o Gitleaks em:

```text
https://github.com/gitleaks/gitleaks/releases/latest
```

Coloque o executavel em:

```text
C:\Users\574201\AUDITOR_LOCAL\tools\gitleaks.exe
```

## Validar ferramentas

```powershell
python -m bandit --version
semgrep --version
.\tools\gitleaks.exe version
```

## Rodar auditoria

```powershell
python auditor.py "C:\caminho\do\projeto"
```

## Saidas

```text
reports/relatorio.md
storage/raw_outputs/gitleaks.json
storage/raw_outputs/semgrep.json
storage/raw_outputs/bandit.json
```

## Criterio de aprovacao

| Nivel | Veredicto |
|---|---|
| CRITICAL | REPROVADO |
| HIGH | REPROVADO |
| MEDIUM | APROVADO |
| LOW | APROVADO |
| LIMPO | APROVADO |
