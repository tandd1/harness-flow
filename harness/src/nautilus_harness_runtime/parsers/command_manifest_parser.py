"""
harness/src/nautilus_harness_runtime/parsers/command_manifest_parser.py

Command Role Contract & Command Manifest Parser for Harness vNext (WP4).
Provides strict verification of command manifests separating executable configurations from task contracts.
"""

import os
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Union

import yaml


class CommandRole(str, Enum):
    PREFLIGHT = "PREFLIGHT"
    PREPARE = "PREPARE"
    ANALYZE = "ANALYZE"
    SPECIFY = "SPECIFY"
    CYCLE = "CYCLE"
    STATUS = "STATUS"
    VERIFY = "VERIFY"
    CLOSE = "CLOSE"
    COMPLETE = "COMPLETE"


class CommandType(str, Enum):
    PYTHON_MODULE = "PYTHON_MODULE"
    PYTHON_SCRIPT = "PYTHON_SCRIPT"
    SHELL_CMD = "SHELL_CMD"
    BINARY = "BINARY"


class CommandManifestValidationError(ValueError):
    """Raised when command_manifest.yaml violates schema, roles, or security rules."""
    pass


@dataclass(frozen=True)
class CommandDefinition:
    command_id: str
    command_role: CommandRole
    command_type: CommandType
    argv: List[str]
    cwd: str
    timeout_seconds: int


class CommandManifest:
    def __init__(self, commands: List[CommandDefinition]):
        self._commands: Dict[str, CommandDefinition] = {}
        for cmd in commands:
            if cmd.command_id in self._commands:
                raise CommandManifestValidationError(f"DUPLICATE_COMMAND_ID: Command ID '{cmd.command_id}' already registered")
            self._commands[cmd.command_id] = cmd

    def get_command(self, command_id: str) -> CommandDefinition:
        if command_id not in self._commands:
            raise CommandManifestValidationError(f"UNKNOWN_COMMAND_ID: Command ID '{command_id}' not found in manifest")
        return self._commands[command_id]

    def has_command(self, command_id: str) -> bool:
        return command_id in self._commands

    def list_commands(self) -> List[CommandDefinition]:
        return list(self._commands.values())


def parse_command_manifest(data: Union[str, Dict[str, Any]]) -> CommandManifest:
    """Parse and validate command manifest YAML string or raw dictionary with strict type checking."""
    if isinstance(data, str):
        try:
            parsed = yaml.safe_load(data)
        except Exception as e:
            raise CommandManifestValidationError(f"YAML_PARSE_ERROR: Failed to parse YAML: {e}") from e
    elif isinstance(data, dict):
        parsed = data
    else:
        raise CommandManifestValidationError("INVALID_MANIFEST_INPUT: Input must be a YAML string or dictionary")

    if not isinstance(parsed, dict) or "commands" not in parsed:
        raise CommandManifestValidationError("INVALID_MANIFEST_SCHEMA: Manifest must be a dict containing a 'commands' list")

    raw_commands = parsed["commands"]
    if not isinstance(raw_commands, list) or not raw_commands:
        raise CommandManifestValidationError("INVALID_MANIFEST_SCHEMA: 'commands' must be a non-empty list")

    definitions: List[CommandDefinition] = []
    for idx, raw in enumerate(raw_commands):
        if not isinstance(raw, dict):
            raise CommandManifestValidationError(f"INVALID_COMMAND_ENTRY: Entry at index {idx} must be a dictionary")

        req_fields = {"command_id", "command_role", "command_type", "argv", "cwd", "timeout_seconds"}
        missing = req_fields - set(raw.keys())
        if missing:
            raise CommandManifestValidationError(f"MISSING_COMMAND_FIELDS: Command at index {idx} missing fields: {sorted(missing)}")

        cmd_id = raw["command_id"]
        if not isinstance(cmd_id, str) or not cmd_id.strip() or " " in cmd_id:
            raise CommandManifestValidationError(f"INVALID_COMMAND_ID: command_id must be a non-empty string without whitespace, got {type(cmd_id).__name__}")

        role_raw = raw["command_role"]
        if not isinstance(role_raw, str):
            raise CommandManifestValidationError(f"INVALID_COMMAND_ROLE: command_role must be a string, got {type(role_raw).__name__}")
        try:
            role = CommandRole(role_raw.upper())
        except ValueError:
            raise CommandManifestValidationError(f"INVALID_COMMAND_ROLE: Role '{role_raw}' is not a valid CommandRole")

        type_raw = raw["command_type"]
        if not isinstance(type_raw, str):
            raise CommandManifestValidationError(f"INVALID_COMMAND_TYPE: command_type must be a string, got {type(type_raw).__name__}")
        try:
            cmd_type = CommandType(type_raw.upper())
        except ValueError:
            raise CommandManifestValidationError(f"INVALID_COMMAND_TYPE: Type '{type_raw}' is not a valid CommandType")

        argv = raw["argv"]
        if not isinstance(argv, list) or not argv or not all(isinstance(arg, str) for arg in argv):
            raise CommandManifestValidationError(f"INVALID_ARGV: Command '{cmd_id}' argv must be a non-empty list of strings")

        cwd = raw["cwd"]
        if not isinstance(cwd, str):
            raise CommandManifestValidationError(f"INVALID_CWD: Command '{cmd_id}' cwd must be a string, got {type(cwd).__name__}")
        if os.path.isabs(cwd) or cwd.startswith("/") or cwd.startswith("\\") or ":" in cwd or ".." in Path(cwd).parts:
            raise CommandManifestValidationError(f"PATH_TRAVERSAL_RISK: Command '{cmd_id}' cwd '{cwd}' must be a safe relative path without traversal")

        timeout = raw["timeout_seconds"]
        if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout <= 0:
            raise CommandManifestValidationError(f"INVALID_TIMEOUT: Command '{cmd_id}' timeout_seconds must be a positive integer (not bool), got {timeout}")

        definitions.append(CommandDefinition(
            command_id=cmd_id,
            command_role=role,
            command_type=cmd_type,
            argv=argv,
            cwd=cwd,
            timeout_seconds=timeout
        ))

    return CommandManifest(definitions)
