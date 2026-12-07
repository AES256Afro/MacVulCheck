"""Opens the MacVulCheck window: python3 MacVulCheck.pyw"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mvs.gui import main  # noqa: E402

if __name__ == '__main__':
    sys.exit(main())
