"""The one way a test moves the call deadline: sift_common's DEADLINE and MARGIN.

Both gateway backends read them when a call is made, so one patch moves every
bound. setattr raises if a name is gone: a renamed constant fails the test,
never lets it pass on the old value.
"""

import sift_common


def patch_deadline(monkeypatch, deadline=None, margin=None):
    if deadline is not None:
        monkeypatch.setattr(sift_common, "DEADLINE", deadline, raising=True)
    if margin is not None:
        monkeypatch.setattr(sift_common, "MARGIN", margin, raising=True)
