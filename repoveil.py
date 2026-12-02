#!/usr/bin/env python3
"""Repoveil — Zero-dependency offline codebase map, reversible secret-safe AI context packer & stdio MCP server.

Requires only Python 3.9+ standard library. Zero network calls.
"""

from __future__ import annotations

import argparse
import ast
import fnmatch
import json
import math
import os
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

VERSION = "1.0.0"

DEFAULT_IGNORE_DIRS: Set[str] = {
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    ".next",
    ".cache",
    ".mypy_cache",
    ".pytest_cache",
    ".idea",
    ".vscode",
}

NOISY_FILES: Set[str] = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "Cargo.lock",
    "composer.lock",
}

ALLOWED_EXTENSIONS: Set[str] = {
    ".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java",
    ".c", ".cpp", ".h", ".cs", ".rb", ".php", ".sh", ".sql",
    ".json", ".yaml", ".yml", ".toml", ".env", ".md", ".txt", ".html", ".css",
}

SECRET_RULES: List[Tuple[str, re.Pattern[str]]] = [
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z0-9 ]*PRIVATE KEY-----")),
    ("DB_URI", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s\"'<>`]+", re.IGNORECASE)),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("API_KEY", re.compile(r"\b(?:sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35})\b")),
    ("BEARER", re.compile(r"\bBearer\s+[A-Za-z0-9._-]{16,}\b")),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("INTERNAL_IP", re.compile(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b")),
]

ENV_SECRET_RE = re.compile(
    r"""(\b[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|AUTH_KEY|PRIVATE_KEY|CREDENTIAL)[A-Z0-9_]*\s*[:=]\s*["']?)([^\s"'`,;\n]{8,})(["']?)""",
    re.IGNORECASE,
)
HIGH_ENTROPY_RE = re.compile(r"\b[A-Za-z0-9_/+=-]{24,}\b")
PLACEHOLDER_RE = re.compile(r"^__[A-Z_]+_\d+__$")


def estimate_tokens(text: str) -> int:
    return max(1, math.ceil(len(text) / 4))


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


class VeilEngine:
    """Deterministic, format-preserving reversible redactor with entropy & .env support."""

    def __init__(self, custom_terms: Optional[Sequence[str]] = None) -> None:
        self.original_to_placeholder: Dict[str, str] = {}
        self.placeholder_to_entry: Dict[str, Dict[str, object]] = {}
        self.counters: Dict[str, int] = {}
        self.custom_terms: List[str] = sorted(
            {t.strip() for t in (custom_terms or []) if len(t.strip()) >= 2},
            key=len,
            reverse=True,
        )

    def _get_placeholder(self, original: str, category: str) -> str:
        if original in self.original_to_placeholder:
            ph = self.original_to_placeholder[original]
            self.placeholder_to_entry[ph]["hits"] = int(self.placeholder_to_entry[ph]["hits"]) + 1
            return ph
        self.counters[category] = self.counters.get(category, 0) + 1
        ph = f"__{category}_{self.counters[category]}__"
        self.original_to_placeholder[original] = ph
        self.placeholder_to_entry[ph] = {
            "placeholder": ph,
            "category": category,
            "original": original,
            "hits": 1,
        }
        return ph

    def redact(self, text: str) -> str:
        out = text
        for category, pattern in SECRET_RULES:
            out = pattern.sub(lambda m: self._get_placeholder(m.group(0), category), out)

        def _env_repl(match: re.Match[str]) -> str:
            prefix, val, suffix = match.group(1), match.group(2), match.group(3)
            if PLACEHOLDER_RE.match(val) or val.startswith("os.getenv"):
                return match.group(0)
            return prefix + self._get_placeholder(val, "SECRET_VAL") + suffix

        out = ENV_SECRET_RE.sub(_env_repl, out)

        def _entropy_repl(match: re.Match[str]) -> str:
            token = match.group(0)
            if PLACEHOLDER_RE.match(token):
                return token
            has_digit = any(c.isdigit() for c in token)
            has_lower = any(c.islower() for c in token)
            has_upper = any(c.isupper() for c in token)
            if has_digit and has_lower and (has_upper or len(token) >= 28) and shannon_entropy(token) >= 3.85:
                return self._get_placeholder(token, "HIGH_ENTROPY")
            return token

        out = HIGH_ENTROPY_RE.sub(_entropy_repl, out)

        for term in self.custom_terms:
            pattern = re.compile(re.escape(term))
            out = pattern.sub(lambda m: self._get_placeholder(m.group(0), "CUSTOM"), out)
        return out

    def restore(self, text: str) -> Tuple[str, int]:
        if not self.placeholder_to_entry:
            return text, 0
        placeholders = sorted(self.placeholder_to_entry.keys(), key=len, reverse=True)
        pattern = re.compile("|".join(re.escape(p) for p in placeholders))
        count = 0

        def _repl(match: re.Match[str]) -> str:
            nonlocal count
            count += 1
            return str(self.placeholder_to_entry[match.group(0)]["original"])

        return pattern.sub(_repl, text), count

    def export_map(self) -> List[Dict[str, object]]:
        return list(self.placeholder_to_entry.values())

    @classmethod
    def from_map(cls, entries: Sequence[Dict[str, object]]) -> "VeilEngine":
        engine = cls()
        for entry in entries:
            ph = str(entry["placeholder"])
            orig = str(entry["original"])
            cat = str(entry.get("category", "CUSTOM"))
            hits = int(entry.get("hits", 1))
            engine.original_to_placeholder[orig] = ph
            engine.placeholder_to_entry[ph] = {
                "placeholder": ph,
                "category": cat,
                "original": orig,
                "hits": hits,
            }
        return engine


def load_gitignore_patterns(root: Path) -> List[str]:
    gi = root / ".gitignore"
    if not gi.is_file():
        return []
    patterns: List[str] = []
    try:
        for line in gi.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = line.strip()
            if not s or s.startswith("#") or s.startswith("!"):
                continue
            patterns.append(s.rstrip("/"))
    except OSError:
        return []
    return patterns


def is_gitignored(rel_posix: str, name: str, patterns: Sequence[str]) -> bool:
    for pat in patterns:
        if fnmatch.fnmatch(rel_posix, pat) or fnmatch.fnmatch(name, pat) or rel_posix.startswith(pat + "/"):
            return True
    return False


def scan_repo(root: Path, max_file_bytes: int = 300_000) -> List[Dict[str, object]]:
    files: List[Dict[str, object]] = []
    root = root.resolve()
    gi_patterns = load_gitignore_patterns(root)

    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        kept_dirs: List[str] = []
        for d in sorted(dirnames):
            if d in DEFAULT_IGNORE_DIRS:
                continue
            sub_rel = d if rel_dir == "." else f"{rel_dir}/{d}"
            if is_gitignored(sub_rel, d, gi_patterns):
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            if fname in NOISY_FILES or fname.endswith((".min.js", ".min.css", ".map")):
                continue
            fpath = Path(dirpath) / fname
            rel = fpath.relative_to(root).as_posix()
            if is_gitignored(rel, fname, gi_patterns):
                continue
            if fpath.suffix.lower() not in ALLOWED_EXTENSIONS and not fname.startswith(".env"):
                continue
            try:
                if fpath.stat().st_size > max_file_bytes:
                    continue
                content = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            files.append({
                "path": rel,
                "content": content,
                "tokens": estimate_tokens(content),
            })
    return files


def extract_dependencies(files: Sequence[Dict[str, object]]) -> List[Dict[str, str]]:
    path_set = {str(f["path"]) for f in files}
    edges: List[Dict[str, str]] = []
    seen: Set[Tuple[str, str]] = set()

    def _resolve(from_path: str, raw_mod: str) -> Optional[str]:
        clean = raw_mod.strip().strip("'\"")
        if not clean:
            return None
        dotted = clean.replace(".", "/")
        from_dir = from_path.rsplit("/", 1)[0] if "/" in from_path else ""
        candidates: List[str] = []
        if clean.startswith("@/"):
            base = "src/" + clean[2:]
            candidates.extend([base, base + ".ts", base + ".tsx", base + ".js", base + ".jsx"])
        elif clean.startswith("."):
            parts = (from_dir.split("/") if from_dir else []) + clean.split("/")
            norm: List[str] = []
            for p in parts:
                if p in ("", "."):
                    continue
                if p == "..":
                    if norm:
                        norm.pop()
                else:
                    norm.append(p)
            base = "/".join(norm)
            candidates.extend([base, base + ".ts", base + ".tsx", base + ".js", base + ".jsx", base + "/index.ts", base + "/index.js"])
        else:
            candidates.extend([clean, dotted + ".py", dotted + "/__init__.py", clean + ".ts", clean + ".js"])
        for c in candidates:
            if c in path_set and c != from_path:
                return c
        for p in path_set:
            if p != from_path and p.startswith(clean + "/"):
                return p
        return None

    js_re = re.compile(r"""(?:import\s+(?:[\s\S]*?\s+from\s+)?|require\(\s*)["']([^"']+)["']""")

    for f in files:
        fpath = str(f["path"])
        content = str(f["content"])
        raw_imports: List[str] = []
        if fpath.endswith(".py"):
            try:
                tree = ast.parse(content)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            raw_imports.append(alias.name)
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        raw_imports.append(node.module)
            except SyntaxError:
                pass
        else:
            raw_imports.extend(js_re.findall(content))

        for mod in raw_imports:
            target = _resolve(fpath, mod)
            if target and (fpath, target) not in seen:
                seen.add((fpath, target))
                edges.append({"from": fpath, "to": target})
    return edges


def generate_codemap(repo_name: str, files: Sequence[Dict[str, object]], edges: Sequence[Dict[str, str]]) -> str:
    lines = [
        f"# CODEMAP — {repo_name}",
        "",
        "> Generated offline by Repoveil (0 dependencies)",
        "",
        f"## Files ({len(files)})",
    ]
    for f in files:
        lines.append(f"- `{f['path']}` (~{f['tokens']} tokens)")
    lines.extend(["", "## Dependency Graph (Mermaid)", "```mermaid", "graph LR"])
    id_map = {str(f["path"]): f"N{i}" for i, f in enumerate(files)}
    for f in files:
        p = str(f["path"])
        lines.append(f'  {id_map[p]}["{p} ({f["tokens"]}t)"]')
    for e in edges:
        lines.append(f"  {id_map[e['from']]} --> {id_map[e['to']]}")
    lines.append("```")
    return "\n".join(lines) + "\n"


def pack_context(
    root: Path,
    selected_paths: Optional[Sequence[str]] = None,
    custom_terms: Optional[Sequence[str]] = None,
    redact: bool = True,
) -> Dict[str, object]:
    files = scan_repo(root)
    edges = extract_dependencies(files)
    sel_set = set(selected_paths) if selected_paths else {str(f["path"]) for f in files}
    engine = VeilEngine(custom_terms=custom_terms)

    blocks: List[str] = []
    packed_tokens = 0
    for f in files:
        if str(f["path"]) not in sel_set:
            continue
        body = engine.redact(str(f["content"])) if redact else str(f["content"])
        packed_tokens += int(f["tokens"])
        blocks.append(f'<file path="{f["path"]}">\n{body.rstrip()}\n</file>')

    prompt = (
        f"<!-- Packed by Repoveil v{VERSION} (Offline, {len(engine.export_map())} unique secrets veiled) -->\n"
        f'<repository name="{root.resolve().name}">\n'
        + "\n\n".join(blocks)
        + "\n</repository>\n"
    )
    return {
        "repo": root.resolve().name,
        "total_files": len(files),
        "selected_files": len(blocks),
        "packed_tokens": packed_tokens,
        "edges": edges,
        "veil_map": engine.export_map(),
        "prompt": prompt,
        "codemap": generate_codemap(root.resolve().name, files, edges),
    }


def install_mcp_config(
    target: str,
    repo_root: Path,
    home_dir: Optional[Path] = None,
    dry_run: bool = False,
) -> List[Dict[str, object]]:
    """Auto-register Repoveil as a zero-dependency stdio MCP server for Claude Code / Cursor."""
    home = (home_dir or Path.home()).resolve()
    script_path = str(Path(__file__).resolve())
    server_entry = {
        "command": sys.executable,
        "args": [script_path, str(repo_root.resolve()), "--mcp"],
    }

    targets: List[Path] = []
    if target in ("claude", "all"):
        targets.append(repo_root.resolve() / ".mcp.json")
    if target in ("cursor", "all"):
        targets.append(home / ".cursor" / "mcp.json")

    results: List[Dict[str, object]] = []
    for cfg_path in targets:
        existing: Dict[str, object] = {}
        if cfg_path.is_file():
            try:
                existing = json.loads(cfg_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                existing = {}
        servers = existing.get("mcpServers")
        if not isinstance(servers, dict):
            servers = {}
        servers["repoveil"] = server_entry
        existing["mcpServers"] = servers

        if not dry_run:
            cfg_path.parent.mkdir(parents=True, exist_ok=True)
            cfg_path.write_text(json.dumps(existing, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

        results.append({"config_path": str(cfg_path), "written": not dry_run, "entry": server_entry})
    return results


def run_mcp_stdio(root: Path, custom_terms: Optional[Sequence[str]] = None) -> None:
    """Zero-dependency JSON-RPC 2.0 stdio MCP server for Claude Code / Cursor / Codex."""
    session_engine = VeilEngine(custom_terms=custom_terms)

    def send(payload: Dict[str, object]) -> None:
        sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
        sys.stdout.flush()

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue

        req_id = req.get("id")
        method = req.get("method", "")
        params = req.get("params") or {}

        if method == "initialize":
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {"name": "repoveil", "version": VERSION},
                    "capabilities": {"tools": {}},
                },
            })
        elif method == "tools/list":
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": [
                        {
                            "name": "get_codebase_map",
                            "description": "Scan local repo offline and return CODEMAP.md + Mermaid dependency graph.",
                            "inputSchema": {"type": "object", "properties": {}},
                        },
                        {
                            "name": "read_redacted_files",
                            "description": "Read selected repo files with deterministic reversible secret redaction.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "paths": {"type": "array", "items": {"type": "string"}}
                                },
                            },
                        },
                        {
                            "name": "restore_text",
                            "description": "Restore placeholders from this session back to original local values.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {"text": {"type": "string"}},
                                "required": ["text"],
                            },
                        },
                    ]
                },
            })
        elif method == "tools/call":
            tool_name = params.get("name")
            args = params.get("arguments") or {}
            if tool_name == "get_codebase_map":
                files = scan_repo(root)
                edges = extract_dependencies(files)
                text = generate_codemap(root.resolve().name, files, edges)
            elif tool_name == "read_redacted_files":
                files = scan_repo(root)
                want = set(args.get("paths") or [str(f["path"]) for f in files])
                chunks = []
                for f in files:
                    if str(f["path"]) in want:
                        chunks.append(f'<file path="{f["path"]}">\n{session_engine.redact(str(f["content"])).rstrip()}\n</file>')
                text = "\n\n".join(chunks)
            elif tool_name == "restore_text":
                restored, _ = session_engine.restore(str(args.get("text", "")))
                text = restored
            else:
                send({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Unknown tool: {tool_name}"},
                })
                continue
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": text}]},
            })
        elif req_id is not None:
            send({"jsonrpc": "2.0", "id": req_id, "result": {}})


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="repoveil",
        description="100% offline visual codebase map & reversible secret-safe AI context packer (0 dependencies).",
    )
    parser.add_argument("path", nargs="?", default=".", help="Repository directory to scan (default: .)")
    parser.add_argument("--files", nargs="*", help="Specific relative file paths to pack")
    parser.add_argument("--custom", default="", help="Comma-separated custom sensitive terms")
    parser.add_argument("--codemap", action="store_true", help="Print CODEMAP.md + Mermaid graph")
    parser.add_argument("--save-map", default="", help="Save reversible veilmap JSON to file")
    parser.add_argument("--restore", default="", help="Restore placeholders in target file using --map")
    parser.add_argument("--map", dest="map_file", default="", help="Path to veilmap JSON for --restore")
    parser.add_argument("--mcp", action="store_true", help="Run zero-dependency JSON-RPC 2.0 stdio MCP server")
    parser.add_argument("--install-mcp", choices=["claude", "cursor", "all"], help="One-line MCP auto-config for Claude Code / Cursor")
    parser.add_argument("--dry-run", action="store_true", help="Preview --install-mcp changes without writing files")
    args = parser.parse_args(argv)

    custom_terms = [t.strip() for t in args.custom.split(",") if t.strip()]
    root = Path(args.path)

    if args.install_mcp:
        res = install_mcp_config(args.install_mcp, root, dry_run=args.dry_run)
        sys.stdout.write(json.dumps(res, indent=2, ensure_ascii=False) + "\n")
        return 0

    if args.mcp:
        run_mcp_stdio(root, custom_terms=custom_terms)
        return 0

    if args.restore:
        if not args.map_file:
            print("Error: --restore requires --map <veilmap.json>", file=sys.stderr)
            return 2
        entries = json.loads(Path(args.map_file).read_text(encoding="utf-8"))
        engine = VeilEngine.from_map(entries)
        restored, _ = engine.restore(Path(args.restore).read_text(encoding="utf-8"))
        sys.stdout.write(restored)
        return 0

    result = pack_context(root, selected_paths=args.files, custom_terms=custom_terms, redact=True)
    if args.save_map:
        Path(args.save_map).write_text(json.dumps(result["veil_map"], indent=2, ensure_ascii=False), encoding="utf-8")

    if args.codemap:
        sys.stdout.write(str(result["codemap"]))
    else:
        sys.stdout.write(str(result["prompt"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
