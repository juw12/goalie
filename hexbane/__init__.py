"""Old name of the package. Hexbane is now called Goalie; this keeps old imports and
`python -m hexbane` working. New code should use `goalie`."""

import importlib
import sys

import goalie
from goalie import *  # noqa: F401,F403

for _name in ("scanner", "toolgate", "lock", "report", "fixes", "probe"):
    sys.modules[f"{__name__}.{_name}"] = importlib.import_module(f"goalie.{_name}")

__version__ = getattr(goalie, "__version__", None)
