from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import tempfile


def output_path(path: Path, root: Path) -> Path:
    """Never replace the workspace itself, a symlink destination or Git metadata."""
    resolved = path.resolve()
    if root not in resolved.parents or any(part.casefold() == ".git" for part in resolved.relative_to(root).parts):
        raise RuntimeError(f"Refusing to modify workspace root or protected path: {path}")
    # The workspace itself may be reached via a system alias (macOS /var).
    for part in (path, *path.parents):
        if part.resolve() == root:
            break
        if part.is_symlink():
            raise RuntimeError(f"Refusing to replace output through a symbolic link: {path}")
    return resolved


def conversion_paths(root: Path, input_dir: str, output_dir: str, report_path: str) -> tuple[Path, Path, Path]:
    source = (root / input_dir).resolve()
    target = output_path(root / output_dir, root)
    report = output_path(root / report_path, root)
    index = output_path(report.with_name("modules.index.json"), root)
    if report.name.casefold() == index.name or report.suffix.lower() in {".sgmodule", ".lpx"}:
        raise RuntimeError("Report filename conflicts with the index or a module")
    for destination in (target, report, index):
        if source == destination or source in destination.parents or destination in source.parents:
            raise RuntimeError("Input and output paths overlap")
    if any(path == target or path in target.parents for path in (index, report)):
        raise RuntimeError("Report or index overlaps the output directory")
    return target, report, index


def publish_tree(source: Path, target: Path, extras: tuple[tuple[Path, Path], ...] = ()) -> None:
    """Prepare complete candidates on each destination volume, then swap with rollback."""
    entries = [(source, target)]
    for staged, path in extras:
        if target in path.parents:
            destination = source / path.relative_to(target)
            destination.parent.mkdir(parents=True, exist_ok=True)
            staged.rename(destination)
        else:
            entries.append((staged, path))

    prepared: list[tuple[Path, Path]] = []
    changed: list[tuple[Path, Path]] = []
    try:
        for staged, path in entries:
            if path.exists() and path.is_dir() != staged.is_dir():
                raise RuntimeError(f"Unexpected output type: {path}")
            path.parent.mkdir(parents=True, exist_ok=True)
            scratch = Path(tempfile.mkdtemp(prefix=".publish-", dir=path.parent))
            prepared.append((scratch, path))
            shutil.move(str(staged), str(scratch / "candidate"))
        for scratch, path in prepared:
            if path.exists():
                os.replace(path, scratch / "previous")
            changed.append((scratch, path))
            os.replace(scratch / "candidate", path)
    except BaseException:
        for scratch, path in reversed(changed):
            if path.exists():
                os.replace(path, scratch / "candidate")
            if (scratch / "previous").exists():
                os.replace(scratch / "previous", path)
        raise
    else:
        # If a rollback itself fails the old bytes must remain recoverable.
        changed.clear()
    finally:
        for scratch, path in prepared:
            if (scratch, path) not in changed or not (scratch / "previous").exists():
                shutil.rmtree(scratch, ignore_errors=True)


def json_without_key(data: object, key: str) -> object:
    if isinstance(data, dict):
        return {item_key: item_value for item_key, item_value in data.items() if item_key != key}
    return data


def json_payload_matches(path: Path, candidate: dict[str, object], ignored_key: str) -> bool:
    if not path.exists():
        return False

    try:
        existing = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False

    return json_without_key(existing, ignored_key) == json_without_key(candidate, ignored_key)


def previous_timestamp(path: Path, key: str) -> str | None:
    if not path.exists():
        return None

    try:
        existing = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None

    value = existing.get(key) if isinstance(existing, dict) else None
    return value if isinstance(value, str) and value else None


def file_contents_match(source: Path, target: Path) -> bool:
    return target.exists() and source.read_bytes() == target.read_bytes()


def tree_contents_match(source: Path, target: Path, excluded_names: set[str]) -> bool:
    if not target.exists():
        return False

    source_files = sorted(path.relative_to(source) for path in source.rglob("*") if path.is_file())
    target_files = sorted(
        path.relative_to(target)
        for path in target.rglob("*")
        if path.is_file() and path.name not in excluded_names
    )
    if source_files != target_files:
        return False

    return all((source / relative).read_bytes() == (target / relative).read_bytes() for relative in source_files)
