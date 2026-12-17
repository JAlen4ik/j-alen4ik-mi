"""Supported inputs and optional binaries for the static stages."""
OPTIONAL = {"yara":"yara", "capa":"capa", "floss":"floss", "die":"diec", "ghidra":"ghidra"}


def route(stage, fmt, available=None):
    if stage == "identify":
        return None
    if fmt in ("Word DOCX", "Word DOCM") and stage != "yara":
        if stage == "structure":
            return None
        return "skipped", "This stage does not handle Word. The structure stage reads main content, relationships and available VBA."
    if fmt in ("PowerShell","PDF") and stage == "structure":
        return None
    if fmt in ("ZIP", "Archive"):
        return "skipped", "General archive attachment contents were not inspected."
    if stage not in ("strings", "yara") and fmt not in ("PE", "ELF"):
        return "skipped", "This stage is intended for PE or ELF."
    binary = OPTIONAL.get(stage)
    if binary and available is not None and available.get(binary) is False:
        return "unavailable", "At service startup the worker could not find tool " + binary + "."
    return None
