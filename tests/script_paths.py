"""Resolve script paths in current and older sample manifests."""

import re
from pathlib import Path


def _family(stem):
    family = re.sub(r"^(packer|protector|obfuscator|cryptor)_", "", stem)
    return re.sub(r"[^a-z0-9]", "", family.lower())


def resolve_script(directory, name):
    directory = directory.resolve(strict=True)
    relative = Path(name)
    if relative.name != name or relative.suffix != ".ds":
        raise ValueError(f"Expected a debug script basename: {name}")
    path = directory / relative
    if not path.is_file():
        candidates = [entry for entry in directory.glob("*.ds")
                      if _family(entry.stem) == _family(relative.stem)]
        if len(candidates) != 1:
            raise FileNotFoundError(path)
        path = candidates[0]
    path = path.resolve(strict=True)
    if path.parent != directory:
        raise ValueError(f"Script is outside {directory}: {name}")
    return path


def resolve_dos_script(directory, name):
    relative = Path(name)
    if len(relative.parts) == 3 and relative.parts[0] == "MS-DOS":
        format_name = {"COM": "COM", "EXE": "MSDOS"}.get(relative.parts[1])
    else:
        format_name = relative.parts[0] if len(relative.parts) == 2 else None
    if format_name not in {"COM", "MSDOS"}:
        raise ValueError(f"Expected a DOS debug script path: {name}")
    return resolve_script(directory / format_name, relative.name)
