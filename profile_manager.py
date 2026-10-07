import json
import os
from database import SecurityDatabase

db = SecurityDatabase()


class ProfileManager:

    def save(self, name: str, base_url: str,
             headers: dict = None,
             auth_token: str = "",
             endpoints: list = None):
        """
        Persist a named API profile.

        Args:
            name       Unique profile name  (e.g. "prod-rcs-api")
            base_url   https://api.example.com
            headers    Custom request headers  {"X-API-Key": "abc"}
            auth_token Bearer token (stored separately for convenience)
            endpoints  List of endpoint dicts for auth/BOLA tests
        """
        db.save_profile(name, base_url,
                        headers=headers or {},
                        auth_token=auth_token,
                        endpoints=endpoints or [])
        print(f"[+] Profile '{name}' saved.")

    def load(self, name: str) -> dict | None:
        profile = db.load_profile(name)
        if not profile:
            print(f"[-] Profile '{name}' not found.")
        return profile

    def list_all(self) -> list:
        profiles = db.list_profiles()
        if not profiles:
            print("No profiles saved yet.")
            return []
        print(f"\n{'-'*60}")
        print(f"{'#':<4} {'Name':<22} {'Base URL':<30} Updated")
        print(f"{'-'*60}")
        for i, p in enumerate(profiles, 1):
            print(f"{i:<4} {p['name']:<22} {p['base_url']:<30} {p['updated_at'][:16]}")
        print(f"{'-'*60}")
        return profiles

    def delete(self, name: str):
        db.delete_profile(name)
        print(f"[-] Profile '{name}' deleted.")

    def export_json(self, name: str, path: str = None):
        """Export a profile to a JSON file for sharing / backup."""
        profile = self.load(name)
        if not profile:
            return
        path = path or f"{name}.profile.json"
        # Strip DB internal fields
        export = {k: v for k, v in profile.items()
                  if k not in ("id", "created_at", "updated_at")}
        with open(path, "w") as f:
            json.dump(export, f, indent=2)
        print(f"📄 Profile exported to {os.path.abspath(path)}")

    def import_json(self, path: str):
        """Import a profile from a JSON file."""
        if not os.path.exists(path):
            print(f"❌ File not found: {path}")
            return
        with open(path) as f:
            data = json.load(f)
        self.save(
            name       = data["name"],
            base_url   = data["base_url"],
            headers    = data.get("headers", {}),
            auth_token = data.get("auth_token", ""),
            endpoints  = data.get("endpoints", []),
        )


# ── CLI helper ────────────────────────────────────────────────────────────────

def interactive_create():
    """Walk the user through creating a new profile interactively."""
    print("\n── Create New API Profile ──")
    name      = input("Profile name (e.g. prod-rcs-api): ").strip()
    base_url  = input("Base URL (e.g. https://api.example.com): ").strip()
    token     = input("Bearer token (leave blank if none): ").strip()

    # Custom headers
    headers = {}
    print("Custom headers — enter KEY=VALUE one per line, blank line to stop:")
    while True:
        line = input("  Header: ").strip()
        if not line:
            break
        if "=" in line:
            k, v = line.split("=", 1)
            headers[k.strip()] = v.strip()

    # Endpoints
    endpoints = []
    print("\nEndpoints to register — format: METHOD /path [protected=true/false]")
    print("Example:  GET /api/v1/messages protected=true")
    print("Blank line to stop:")
    while True:
        line = input("  Endpoint: ").strip()
        if not line:
            break
        parts    = line.split()
        if len(parts) < 2:
            continue
        method   = parts[0].upper()
        path     = parts[1]
        full_url = base_url.rstrip("/") + "/" + path.lstrip("/")
        protected = True
        for p in parts[2:]:
            if "protected" in p.lower():
                protected = "true" in p.lower()
        endpoints.append({
            "url":       full_url,
            "method":    method,
            "protected": protected,
            "token":     token,
        })

    pm = ProfileManager()
    pm.save(name, base_url, headers, token, endpoints)
    return pm.load(name)


if __name__ == "__main__":
    import sys
    pm = ProfileManager()

    if len(sys.argv) < 2:
        print("Usage: python3 profile_manager.py [list|create|delete <name>|export <name>|import <file>]")
        sys.exit(0)

    cmd = sys.argv[1]
    if cmd == "list":
        pm.list_all()
    elif cmd == "create":
        interactive_create()
    elif cmd == "delete" and len(sys.argv) > 2:
        pm.delete(sys.argv[2])
    elif cmd == "export" and len(sys.argv) > 2:
        pm.export_json(sys.argv[2])
    elif cmd == "import" and len(sys.argv) > 2:
        pm.import_json(sys.argv[2])
    else:
        print("Unknown command.")
