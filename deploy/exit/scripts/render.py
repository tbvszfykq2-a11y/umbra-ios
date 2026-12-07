#!/usr/bin/env python3
"""Render a {{PLACEHOLDER}} template from UMBRA_* environment variables.

Usage: render.py TEMPLATE OUTPUT
Use OUTPUT "-" to write to stdout (used for the client config, which must not
be persisted on the exit host).
"""

from __future__ import annotations

import os
import re
import sys
import tempfile

PLACEHOLDER = re.compile(r"\{\{([A-Z0-9_]+)\}\}")


def main() -> None:
    if len(sys.argv) != 3:
        sys.exit("usage: render.py TEMPLATE OUTPUT")

    template_path, output = sys.argv[1], sys.argv[2]
    with open(template_path, encoding="utf-8") as fh:
        text = fh.read()

    missing: list[str] = []

    def replace(match: re.Match[str]) -> str:
        name = match.group(1)
        env_name = "UMBRA_" + name
        if env_name not in os.environ:
            missing.append(name)
            return match.group(0)
        return os.environ[env_name]

    rendered = PLACEHOLDER.sub(replace, text)
    if missing:
        sys.exit("missing environment variables: " + ", ".join(sorted(set(missing))))

    if output == "-":
        sys.stdout.write(rendered)
        return

    directory = os.path.dirname(os.path.abspath(output))
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".render-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(rendered)
        os.replace(tmp, output)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


if __name__ == "__main__":
    main()
