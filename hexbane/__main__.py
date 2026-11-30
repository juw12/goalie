"""`python -m hexbane` still works; it runs Goalie."""

import sys

from goalie.__main__ import main

if __name__ == "__main__":
    sys.exit(main())
