from typing import Dict, Any

class ProjectProfileValidationError(Exception):
    """Raised when project_profile.yaml fails schema validation."""
    pass

class ProjectProfileSchemaValidator:
    """Strict schema validator for repository project_profile.yaml."""

    ALLOWED_TOP_LEVEL_KEYS = {"schema_version", "project_id", "repository", "verification", "backends", "governance"}
    REQUIRED_TOP_LEVEL_KEYS = {"schema_version", "project_id", "repository", "verification", "backends", "governance"}
    REQUIRED_REPOSITORY_KEYS = {"default_branch", "protected_paths", "evidence_paths", "source_paths", "test_paths"}
    REQUIRED_GOVERNANCE_KEYS = {"manual_mutation_default", "ready_for_owner_review"}
    VALID_SUITE_LEVELS = {"component", "integration", "canonical"}

    @classmethod
    def validate(cls, config: Dict[str, Any]) -> bool:
        if not isinstance(config, dict):
            raise ProjectProfileValidationError("Project profile must be a YAML dictionary.")

        # Check unknown top-level keys
        unknown_keys = set(config.keys()) - cls.ALLOWED_TOP_LEVEL_KEYS
        if unknown_keys:
            raise ProjectProfileValidationError(f"Unknown top-level keys detected: {sorted(list(unknown_keys))}")

        # Check missing top-level keys
        missing_top = cls.REQUIRED_TOP_LEVEL_KEYS - set(config.keys())
        if missing_top:
            raise ProjectProfileValidationError(f"Missing required top-level key(s): {sorted(list(missing_top))}")

        if config.get("schema_version") != 1:
            raise ProjectProfileValidationError(f"Unsupported schema_version: {config.get('schema_version')}. Expected 1.")

        project_id = config.get("project_id")
        if not isinstance(project_id, str) or not project_id.strip():
            raise ProjectProfileValidationError("project_id must be a non-empty string.")

        # Validate repository block
        repo = config.get("repository")
        if not isinstance(repo, dict):
            raise ProjectProfileValidationError("'repository' section must be a dictionary.")

        missing_repo = cls.REQUIRED_REPOSITORY_KEYS - set(repo.keys())
        if missing_repo:
            raise ProjectProfileValidationError(f"Missing required repository key(s): {sorted(list(missing_repo))}")

        default_branch = repo.get("default_branch")
        if not isinstance(default_branch, str) or not default_branch.strip():
            raise ProjectProfileValidationError("repository.default_branch must be a non-empty string.")

        # Validate path lists
        for pkey in ["protected_paths", "evidence_paths", "source_paths", "test_paths"]:
            paths = repo.get(pkey)
            if not isinstance(paths, list) or len(paths) == 0:
                raise ProjectProfileValidationError(f"repository.{pkey} must be a non-empty list of string path patterns.")
            for p in paths:
                if not isinstance(p, str) or not p.strip():
                    raise ProjectProfileValidationError(f"repository.{pkey} contains an invalid or empty path string.")

        # Validate verification block
        verification = config.get("verification")
        if not isinstance(verification, dict):
            raise ProjectProfileValidationError("'verification' section must be a dictionary.")

        suites = verification.get("canonical_suites")
        if not isinstance(suites, dict) or not suites:
            raise ProjectProfileValidationError("verification.canonical_suites must be a non-empty dictionary.")

        for sname, sdef in suites.items():
            if not isinstance(sdef, dict):
                raise ProjectProfileValidationError(f"Canonical suite '{sname}' must be a dictionary.")
            cmd = sdef.get("command")
            if not isinstance(cmd, str) or not cmd.strip():
                raise ProjectProfileValidationError(f"Canonical suite '{sname}.command' must be a non-empty string.")
            level = sdef.get("level")
            if level not in cls.VALID_SUITE_LEVELS:
                raise ProjectProfileValidationError(f"Canonical suite '{sname}.level' must be one of {sorted(list(cls.VALID_SUITE_LEVELS))}, got '{level}'")

        # Validate backends block
        backends = config.get("backends")
        if not isinstance(backends, dict):
            raise ProjectProfileValidationError("'backends' section must be a dictionary.")

        for bname, bdef in backends.items():
            if not isinstance(bdef, dict):
                raise ProjectProfileValidationError(f"Backend '{bname}' must be a dictionary.")
            verifier = bdef.get("verifier")
            if not isinstance(verifier, str) or not verifier.strip():
                raise ProjectProfileValidationError(f"Backend '{bname}.verifier' must be a non-empty string.")
            mock_allowed = bdef.get("mock_allowed")
            if not isinstance(mock_allowed, bool):
                raise ProjectProfileValidationError(f"Backend '{bname}.mock_allowed' must be a boolean.")

        # Validate governance block
        gov = config.get("governance")
        if not isinstance(gov, dict):
            raise ProjectProfileValidationError("'governance' section must be a dictionary.")

        missing_gov = cls.REQUIRED_GOVERNANCE_KEYS - set(gov.keys())
        if missing_gov:
            raise ProjectProfileValidationError(f"Missing required governance key(s): {sorted(list(missing_gov))}")

        if gov.get("manual_mutation_default") != "contaminated":
            raise ProjectProfileValidationError(f"Governance 'manual_mutation_default' must be strictly 'contaminated', got '{gov.get('manual_mutation_default')}'")

        rfor = gov.get("ready_for_owner_review")
        if not isinstance(rfor, dict) or rfor.get("derived_only") is not True:
            raise ProjectProfileValidationError("Governance 'ready_for_owner_review.derived_only' must be set to True.")

        return True
