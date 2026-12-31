"""The Linux spike's stand-in Python package: its
setup.py runs the stand-in install script that STANDIN_PROBE names, if any,
whenever pip builds it."""
import os
import subprocess

from setuptools import setup

probe = os.environ.get("STANDIN_PROBE")
if probe:
    subprocess.run([probe, "pip-setup.py"], check=False)

setup(name="guard-spike-standin", version="1.0.0", py_modules=[])
