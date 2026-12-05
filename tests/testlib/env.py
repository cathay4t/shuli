# SPDX-License-Identifier: Apache-2.0

import atexit
import itertools
import os
import shutil
import tempfile

from .cmdlib import exec_cmd

# Every test run gets its own directory for configs, logs and pid files.
# The directory is removed when the pytest process exits unless
# SHULI_TEST_KEEP=1 is set for failure diagnosis.
TEST_RUN_DIR = tempfile.mkdtemp(prefix=f"shuli-test-{os.getpid()}-")
if os.environ.get("SHULI_TEST_KEEP") == "1":
    print(f"preserving test artifacts in {TEST_RUN_DIR}")
else:
    atexit.register(shutil.rmtree, TEST_RUN_DIR, ignore_errors=True)

_name_counter = itertools.count()


def run_path(name):
    """Return a path inside the per-run temporary directory."""
    return os.path.join(TEST_RUN_DIR, name)


def unique_name(prefix):
    """Return a process-unique name for network namespaces or sockets."""
    return f"{prefix}-{os.getpid()}-{next(_name_counter)}"


def has_kernel_module(name):
    try:
        exec_cmd(f"modprobe {name} -n".split())
        return True
    except Exception:
        return False
