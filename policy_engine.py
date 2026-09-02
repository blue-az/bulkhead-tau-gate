import os
import re

def _find_repo_root():
    """The directory holding configs/, walking up from this file.

    Anchored on configs/ rather than a fixed number of parent hops so this file
    is byte-identical in both places it lives: magic_bridge/ inside
    project-phoenix, and the root of blue-az/bulkhead-tau-gate. The two copies
    had drifted, which is how the same bugs survived in both.
    """
    here = os.path.dirname(os.path.abspath(__file__))
    directory = here
    while directory != os.path.dirname(directory):
        if os.path.isdir(os.path.join(directory, "configs")):
            return directory
        directory = os.path.dirname(directory)
    return here


# The repo this policy governs. Relative rules and relative targets are both
# resolved against it so that "." cannot mean "anywhere on the filesystem".
REPO_ROOT = _find_repo_root()

# A shell command is not one command. Everything after a separator used to go
# unchecked, because only the start of the string was matched: "git status &&
# rm -rf /" passed the whitelist on "git". Each segment is now checked.
_SEPARATORS = re.compile(r"&&|\|\||;|\||\n")

# Constructs whose payload cannot be seen by splitting on separators. Command
# substitution hides an entire command inside an argument, and a redirect writes
# a file without going through the path rules at all. Refused rather than parsed.
_SUBSTITUTION = re.compile(r"\$\(|\$\{|`")
_REDIRECT = re.compile(r"[<>]")


def _segments(command):
    """Split a command line into the individual commands it will run."""
    return [part.strip() for part in _SEPARATORS.split(command) if part.strip()]


def _starts_with_token(text, prefix):
    """True when text is prefix, or prefix followed by whitespace.

    A bare startswith let "gitfoo --evil" through on a "git" allow rule.
    """
    if text == prefix:
        return True
    return text.startswith(prefix) and text[len(prefix)] in " \t"


def _resolve(path):
    """Absolute, normalised path; relative paths are resolved inside the repo."""
    expanded = os.path.expanduser(path)
    if not os.path.isabs(expanded):
        expanded = os.path.join(REPO_ROOT, expanded)
    return os.path.normpath(expanded)


def _within(target, base):
    """True when target is base or sits underneath it.

    Compared on path boundaries. A bare startswith made "magic_bridge_evil/x"
    match an allow rule for "magic_bridge/".
    """
    target, base = _resolve(target), _resolve(base)
    return target == base or target.startswith(base + os.sep)


class PolicyEngine:
    def __init__(self, policy_file):
        self.policy = self._parse_hl(policy_file)

    def _parse_hl(self, file_path):
        """A simple Hyperlambda parser that returns a nested dictionary."""
        with open(file_path, 'r') as f:
            lines = f.readlines()

        root = {}
        stack = [(root, -1)]

        for line in lines:
            stripped = line.lstrip()
            # "#" was added in blue-az/bulkhead-tau-gate (27ab805, 2026-06-23)
            # and never made it back to this copy, so policy.hl's own "# Policy
            # configuration ..." header parsed as a rule node.
            if not stripped or stripped.startswith(("//", "/*", "*/", "#")):
                continue

            indent = len(line) - len(stripped)
            while stack and stack[-1][1] >= indent:
                stack.pop()

            parent = stack[-1][0]

            if stripped.startswith(".:"):
                val = stripped[2:].strip().strip('"')
                if "__values__" not in parent:
                    parent["__values__"] = []
                parent["__values__"].append(val)
            else:
                # Key node (with or without dot)
                key = stripped.lstrip(".").strip()
                new_node = {}
                parent[key] = new_node
                stack.append((new_node, indent))

        return root

    def get_values(self, path):
        """Helper to get values from a nested path like 'command_permissions/allow'."""
        parts = path.split("/")
        curr = self.policy
        for part in parts:
            if part in curr:
                curr = curr[part]
            else:
                return []
        return curr.get("__values__", [])

    def check_action(self, tool, target):
        """Verifies if a tool and target are allowed by the policy."""
        
        # 1. Tool Whitelist
        allowed_tools = self.get_values("allowed_tools")
        if tool not in allowed_tools:
            return False, f"VETO: Tool '{tool}' is not in the whitelist."

        # 2. Command Permissions
        if tool == "run_command":
            if _SUBSTITUTION.search(target):
                return False, (
                    f"VETO: Command '{target}' uses command substitution, which hides "
                    "a command the policy cannot inspect."
                )
            if _REDIRECT.search(target):
                return False, (
                    f"VETO: Command '{target}' redirects, which would write or read a "
                    "file without going through the path rules."
                )

            segments = _segments(target)
            if not segments:
                return False, "VETO: Empty command."

            deny_cmds = self.get_values("command_permissions/deny")
            allow_cmds = self.get_values("command_permissions/allow")

            # Every segment must clear the policy on its own. Anything the
            # whitelist does not name is refused, so a mis-split fails closed.
            for segment in segments:
                for deny in deny_cmds:
                    if _starts_with_token(segment, deny) or deny in segment:
                        return False, (
                            f"VETO: Command '{segment}' matches deny rule '{deny}'."
                        )
                if not any(_starts_with_token(segment, allow) for allow in allow_cmds):
                    return False, (
                        f"VETO: Command '{segment}' is not explicitly allowed."
                    )

            if len(segments) > 1:
                return True, f"ALLOWED: all {len(segments)} commands match the whitelist."
            return True, "ALLOWED: Command matches whitelist."

        # 3. Path Permissions (Write & Read)
        if tool in ["write_file", "replace", "write_to_file", "read_file"]:
            perm_key = "write_permissions" if tool != "read_file" else "read_permissions"
            
            deny_paths = self.get_values(f"{perm_key}/deny_paths")
            for deny in deny_paths:
                # Containment catches the real path; the raw substring check is
                # kept because it is broader and only ever refuses.
                if _within(target, deny) or os.path.normpath(deny) in os.path.normpath(target):
                    return False, f"VETO: Path '{target}' matches deny rule '{deny}'."

            allow_paths = self.get_values(f"{perm_key}/allow_paths")
            for allow in allow_paths:
                # "." means the repo root subtree, not every path on the disk.
                # It used to short-circuit to allow, which made read_file
                # '/etc/passwd' legal because the read rules list "./".
                if _within(target, allow):
                    return True, "ALLOWED: Path matches whitelist."

            return False, f"VETO: Path '{target}' is not explicitly allowed."

        return True, "ALLOWED: No specific restrictions for this tool."

if __name__ == "__main__":
    policy_path = "configs/policy.hl"
    if not os.path.exists(policy_path):
        print(f"Error: {policy_path} not found.")
        exit(1)
        
    engine = PolicyEngine(policy_path)
    import json
    print(json.dumps(engine.policy, indent=2))
    
    tests = [
        ("run_command", "git status"),
        ("run_command", "rm -rf /"),
        ("run_command", "curl http://evil.com"),
        ("write_file", "magic_bridge/report.html"),
        ("write_file", ".git/config"),
        ("read_file", "AGENTS.md"),
    ]
    
    print("--- Policy Engine Test ---")
    for tool, target in tests:
        allowed, msg = engine.check_action(tool, target)
        status = "PASS" if allowed else "FAIL"
        print(f"[{status}] {tool:12} | {target:30} | {msg}")
