"""
Verify the scanner against the REAL Windows registry on this PC (read-only). Run on Windows:

    python verify_windows_apps.py
    python verify_windows_apps.py "Visual Studio Code" "Slack"      # check your own list instead

Nothing is assumed: every status below comes from entries actually found in the registry uninstall keys.
Exit code: 0 = scan succeeded, 1 = scan failed/partial or not on Windows.
"""
import sys

import software_inventory as inv

DEFAULT_APPS = ["Visual Studio Code", "Python", "MongoDB", "MongoDB Compass", "Docker Desktop", "Google Chrome", "Node.js"]


def main() -> int:
    apps = sys.argv[1:] or DEFAULT_APPS
    health = inv.build_health_response()
    print(f"Platform: {health['platform']} | registry readable: {health['registry_readable']} | read-only: {health['read_only']}")
    if not health["registry_readable"]:
        print(f"Unable to verify: {health['detail']}\nRun this on the Windows host (not in Docker/WSL/Linux).")
        return 1
    result = inv.scanner.get(refresh=True)
    scan = result["scan"]
    print(f"Scan status: {scan['status']} | {len(result['items'])} entries | {scan['duration_ms']} ms")
    for loc in scan["locations"]:
        print(f"  - {loc['location']}: {loc['status']} ({loc['entries']} entries)" + (f" ERROR {loc['error']}" if loc["error"] else ""))
    print()
    for app in apps:
        r = inv.build_search_response(app)
        print(f"{app:<22} -> {r['status_label']}")
        for m in r["matches"][:5]:
            print(f"      {m['name']} | version {m['version'] or 'n/a'} | publisher {m['publisher'] or 'n/a'}"
                  f" | installed {m['install_date'] or 'n/a'} | {m['install_location'] or 'location n/a'}")
    return 0 if scan["status"] == "success" else 1


if __name__ == "__main__":
    sys.exit(main())
