"""Install/remove the Ignite Local Agent as a Windows service."""

import sys


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in ("install", "remove"):
        print("Usage: python install_local_service.py [install|remove]")
        print()
        print("  install  — Register Ignite Local Agent as a Windows service")
        print("  remove   — Unregister the service")
        print()
        print("Must be run as Administrator.")
        sys.exit(1)

    from ignite.local.service import install_service, remove_service

    if sys.argv[1] == "install":
        install_service()
    else:
        remove_service()


if __name__ == "__main__":
    main()
