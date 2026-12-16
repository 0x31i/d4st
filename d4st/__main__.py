"""Module entrypoint so `python -m d4st ...` works (same as the installed `d4st` script).

Used by `d4st run` to launch suite members as isolated subprocesses, which keeps each
member's D4ST_* environment separate (apply_env mutates os.environ in-process).
"""
from .cli import main

if __name__ == "__main__":
    main()
