"""Hypothesis profiles shared by every property-based test in the suite.

Both profiles run 50 examples per property and drop the per-example deadline: the
parser properties write and parse a file per example, and a slow disk or a busy runner
must not turn latency into a failure.

* ``dev`` (local default) draws new examples on every run and keeps Hypothesis' example
  database, so an input that once failed is replayed first until it passes.
* ``ci`` extends Hypothesis' built-in CI profile (fixed seed, no example database), so
  every run of a commit draws the same examples and a red build is reproducible rather
  than intermittent.

Select with ``HYPOTHESIS_PROFILE=dev|ci``; otherwise ``ci`` is used when the ``CI``
environment variable is set (GitHub Actions sets it).
"""

from __future__ import annotations

import os

from hypothesis import settings

settings.register_profile("dev", deadline=None, max_examples=50)
settings.register_profile("ci", parent=settings.get_profile("ci"), max_examples=50)
settings.load_profile(
    os.environ.get("HYPOTHESIS_PROFILE") or ("ci" if os.environ.get("CI") else "dev")
)
