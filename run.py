import sys

if sys.argv[1:2] == ["--analyse"]:          # the examination of one file, in a process of its own and without any window
    from sysnet.scan import worker
    sys.exit(worker(sys.argv[2:]))

from sysnet.app import main

sys.exit(main())
