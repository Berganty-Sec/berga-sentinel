import sys


def _entry():
    # Headless periodic mode (Task Scheduler): no desktop/Tk import.
    if len(sys.argv) > 1 and sys.argv[1] == "scan-and-send":
        from .pipeline import scan_and_send_main
        raise SystemExit(scan_and_send_main(sys.argv[2:]))
    from .app import main
    main()


if __name__ == "__main__":
    _entry()
