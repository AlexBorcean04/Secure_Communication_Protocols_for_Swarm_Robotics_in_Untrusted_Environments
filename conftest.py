"""Make `pytest` import the demo package + entry script."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
