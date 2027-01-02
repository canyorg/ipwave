import sys

if sys.argv[1:2] == ["--analyse"]:          # a process of its own that only reads one file; without any window
    from .scan import worker
    raise SystemExit(worker(sys.argv[2:]))

from .app import main

raise SystemExit(main())
