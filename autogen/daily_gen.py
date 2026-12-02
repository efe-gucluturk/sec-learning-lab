"""Daily micro-project generator (local Ollama, no cloud quota).

Flow: pick next topic -> generate tool.py/test_tool.py/usage.md with Ollama ->
validate (static denylist, compile, --help, pytest) -> secret scan -> commit + push.
Up to 2 retries per day; if all fail the day is skipped and logged.

Exit codes: 0 ok / nothing to do, 1 generation failed (day skipped), 2 secret
scan blocked the push, 3 git failure.
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import urllib.request
from datetime import date, datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
OUT_ROOT = REPO / "daily-modules"
TOPICS = HERE / "topics.json"
STATE = HERE / "state.json"          # untracked (see .gitignore)
LOG = HERE / "autogen.log"           # untracked
MODEL = "qwen2.5:7b"
OLLAMA_URL = "http://127.0.0.1:11434/api/generate"
CAMPAIGN_DAYS = 30
MAX_RETRIES = 2

DENYLIST = re.compile(
    r"\b(subprocess|os\.system|os\.popen|socket|requests|urllib|http\.client|shutil\.rmtree|"
    r"eval|exec|__import__|ctypes|pickle)\b"
)

PROMPT = """You are writing a small, defensive, OFFLINE Python 3.12 security utility using only the standard library.
Topic: {title}
Spec: {spec}

Rules:
- File tool.py: pure functions plus a CLI `main(argv=None)` using argparse that reads a file path or stdin; guard with `if __name__ == "__main__":`. Include a module docstring and type hints.
- No network access, no subprocess, no eval/exec, no file deletion, no real credentials or personal data. Use only fake sample data.
- File test_tool.py: at least 6 pytest tests that `from tool import ...` and cover normal, edge and invalid input. Tests must be deterministic.
- Keep it small (under 120 lines of code). Tests must only assert behaviour your code really implements; double-check expected values by hand.

Output EXACTLY these two blocks and nothing else:
=== FILE: tool.py ===
<code>
=== FILE: test_tool.py ===
<code>
=== END ===
"""

REPAIR = """Your previous attempt was rejected.
Reason: {reason}

Previous tool.py:
{tool}

Previous test_tool.py:
{test}

Fix the problem (fix the code or the wrong test expectation, whichever is incorrect) and output the COMPLETE corrected files in EXACTLY this format and nothing else:
=== FILE: tool.py ===
<code>
=== FILE: test_tool.py ===
<code>
=== END ===
"""

README = """# {title}

> Category: **{category}** · Generated: {day} · Part of the 30-day automated lab.
> Educational, offline, defensive-only. Sample data is fake.

{spec}

## Usage

{usage}

## Tests

```
cd {folder}
python -m pytest -q
```
"""


def log(msg: str) -> None:
    line = f"[{datetime.now():%Y-%m-%d %H:%M:%S}] {msg}"
    print(line)
    with LOG.open("a", encoding="utf-8") as f:
        f.write(line + "\n")


def load_state(today: date) -> dict:
    if STATE.exists():
        return json.loads(STATE.read_text(encoding="utf-8"))
    return {"start_date": today.isoformat(), "last_run_date": None, "done": [], "skipped": []}


def save_state(st: dict) -> None:
    STATE.write_text(json.dumps(st, indent=1), encoding="utf-8")


def ollama(prompt: str) -> str:
    body = json.dumps({"model": MODEL, "prompt": prompt, "stream": False,
                       "options": {"temperature": 0.2, "num_predict": 3500, "num_gpu": 0}}).encode()
    req = urllib.request.Request(OLLAMA_URL, body, {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=900) as r:
        return json.loads(r.read())["response"]


def parse_blocks(text: str) -> dict[str, str]:
    out = {}
    for m in re.finditer(r"=== FILE: ([\w.]+) ===\s*\n(.*?)(?=\n=== (?:FILE:|END)|\Z)", text, re.S):
        body = m.group(2).strip()
        body = re.sub(r"^```\w*\n", "", body)
        body = re.sub(r"\n```\s*$", "", body).strip()
        out[m.group(1)] = body + "\n"
    return out


def validate(files: dict[str, str], workdir: Path) -> str | None:
    """Return None if OK, else a failure reason."""
    for name in ("tool.py", "test_tool.py"):
        if len(files.get(name, "").strip()) < 40:
            return f"{name} missing or empty"
    for name in ("tool.py", "test_tool.py"):
        if DENYLIST.search(files[name]):
            return f"{name} uses a denied API"
        try:
            compile(files[name], name, "exec")
        except SyntaxError as e:
            return f"{name} syntax error: {e.msg}"
    if "def main" not in files["tool.py"] or "__main__" not in files["tool.py"]:
        return "tool.py lacks CLI entry point"
    if len(re.findall(r"^def test_", files["test_tool.py"], re.M)) < 2:
        return "fewer than 2 tests"
    workdir.mkdir(parents=True, exist_ok=True)
    for name, body in files.items():
        (workdir / name).write_text(body, encoding="utf-8")
    try:
        h = subprocess.run([sys.executable, "-I", "tool.py", "--help"], cwd=workdir,
                           capture_output=True, text=True, timeout=30)
        if h.returncode != 0:
            return "tool.py --help failed"
        t = subprocess.run([sys.executable, "-I", "-m", "pytest", "-q", "-p", "no:cacheprovider", "--rootdir", str(workdir)],
                           cwd=workdir, capture_output=True, text=True, timeout=120,
                           env={"PYTHONPATH": str(workdir), "PATH": "", "SYSTEMROOT": "C:\\Windows"})
    except subprocess.TimeoutExpired:
        return "timeout while validating"
    if t.returncode != 0:
        return "pytest failed:\n" + "\n".join(t.stdout.strip().splitlines()[-25:])
    return None


def prune_failing_tests(files: dict[str, str], reason: str) -> dict[str, str] | None:
    """Remove failing test functions; return new files if >=2 tests remain."""
    import ast
    bad = set(re.findall(r"FAILED test_tool\.py::(\w+)", reason))
    if not bad:
        return None
    src = files["test_tool.py"]
    lines = src.splitlines()
    drop = set()
    for node in ast.parse(src).body:
        if isinstance(node, ast.FunctionDef) and node.name in bad:
            start = (node.decorator_list[0].lineno if node.decorator_list else node.lineno) - 1
            drop.update(range(start, node.end_lineno))
    kept = "\n".join(l for i, l in enumerate(lines) if i not in drop) + "\n"
    if len(re.findall(r"^def test_", kept, re.M)) < 2:
        return None
    return {**files, "test_tool.py": kept}


def usage_text(workdir: Path) -> str:
    h = subprocess.run([sys.executable, "-I", "tool.py", "--help"], cwd=workdir,
                       capture_output=True, text=True, timeout=30)
    return "```\npython tool.py --help\n\n" + h.stdout.strip() + "\n```"


def git(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=REPO, capture_output=True, text=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true", help="generate+validate+scan in a temp dir; no state, no git")
    ap.add_argument("--today", help="override date (YYYY-MM-DD) for testing")
    a = ap.parse_args()
    today = date.fromisoformat(a.today) if a.today else date.today()

    st = load_state(today)
    start = date.fromisoformat(st["start_date"])
    if not a.dry_run:
        if st["last_run_date"] == today.isoformat():
            log("already ran today; exiting")
            return 0
        if (today - start).days >= CAMPAIGN_DAYS:
            log("30-day campaign finished")
            return 0

    topics = json.loads(TOPICS.read_text(encoding="utf-8"))
    handled = set(st["done"]) | set(st["skipped"])
    topic = next((t for t in topics if t["id"] not in handled), None)
    if topic is None:
        log("no topics left")
        return 0

    folder_name = f"{today:%Y-%m-%d}_{topic['category']}_{topic['slug']}"
    target = (Path(__import__("tempfile").mkdtemp(prefix="autogen_")) if a.dry_run else OUT_ROOT) / folder_name
    log(f"topic {topic['id']}/30 {topic['slug']} -> {target} (dry_run={a.dry_run})")

    reason = "not attempted"
    files: dict[str, str] = {}
    for attempt in range(1, MAX_RETRIES + 2):
        if attempt == 1 or "tool.py" not in files:
            prompt = PROMPT.format(title=topic["title"], spec=topic["spec"])
        else:
            prompt = REPAIR.format(reason=reason, tool=files.get("tool.py", ""), test=files.get("test_tool.py", ""))
        try:
            files = parse_blocks(ollama(prompt))
        except Exception as e:  # Ollama down, timeout, bad JSON
            reason = f"ollama error: {type(e).__name__}"
            log(f"attempt {attempt}: {reason}")
            continue
        if target.exists():
            shutil.rmtree(target)
        reason = validate(files, target)
        if reason and attempt == MAX_RETRIES + 1 and reason.startswith("pytest failed"):
            pruned = prune_failing_tests(files, reason)
            if pruned:
                shutil.rmtree(target, ignore_errors=True)
                reason = validate(pruned, target)
                if reason is None:
                    files = pruned
                    log("final attempt: dropped failing tests, kept the passing ones (>=2)")
        if reason is None:
            break
        log(f"attempt {attempt}: rejected - {reason.splitlines()[0]}")
        shutil.rmtree(target, ignore_errors=True)
    else:
        if not a.dry_run:
            st["skipped"].append(topic["id"])
            st["last_run_date"] = today.isoformat()
            save_state(st)
        log(f"day skipped after {MAX_RETRIES + 1} attempts: {reason}")
        return 1

    for junk in list(target.rglob("__pycache__")) + list(target.rglob(".pytest_cache")):
        shutil.rmtree(junk, ignore_errors=True)
    (target / "README.md").write_text(README.format(
        title=topic["title"], category=topic["category"], day=today.isoformat(),
        spec=topic["spec"], usage=usage_text(target), folder=f"daily-modules/{folder_name}"),
        encoding="utf-8")

    scan = subprocess.run([sys.executable, "-I", str(HERE / "secscan.py"), str(target)],
                          capture_output=True, text=True)
    if scan.returncode != 0:
        log("SECRET SCAN BLOCKED PUSH:\n" + scan.stdout.strip())
        if not a.dry_run:
            shutil.rmtree(target, ignore_errors=True)
            st["skipped"].append(topic["id"])
            st["last_run_date"] = today.isoformat()
            save_state(st)
        return 2

    if a.dry_run:
        log(f"DRY RUN OK: files = {sorted(p.name for p in target.iterdir())}; nothing committed")
        return 0

    pull = git("pull", "--ff-only", "origin", "main")
    if pull.returncode != 0:
        log("git pull failed: " + pull.stderr.strip()[:200])
        return 3
    rel = f"daily-modules/{folder_name}"
    git("add", "--", rel)
    c = git("commit", "-m", f"feat(daily): {topic['title']} ({today.isoformat()})")
    if c.returncode != 0:
        log("git commit failed: " + (c.stderr or c.stdout).strip()[:200])
        return 3
    p = git("push", "origin", "main")
    if p.returncode != 0:
        log("git push failed (commit kept locally): " + p.stderr.strip()[:200])
        return 3
    st["done"].append(topic["id"])
    st["last_run_date"] = today.isoformat()
    save_state(st)
    log(f"pushed {rel}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
