"""Patch registry.  A patch is a function `fn(img: Image)` registered for a firmware profile.

    from ft5d_patcher.registry import patch

    @patch("my-feature", profile="ft5d-main-121-usa", requires=["other-patch"],
           description="what it does")
    def my_feature(img):
        img.hook(0x1234, "...original bytes...", lambda a: (a.jsr(0x5678), a.jmp(0x123c)))
"""
PATCHES = {}      # profile id -> {name: Patch}


class Patch:
    def __init__(self, name, fn, profile, requires, description):
        self.name, self.fn, self.profile = name, fn, profile
        self.requires, self.description = list(requires), description


def patch(name, profile, requires=(), description=""):
    def deco(fn):
        PATCHES.setdefault(profile, {})[name] = Patch(name, fn, profile, requires, description or (fn.__doc__ or "").strip())
        return fn
    return deco


def resolve(profile, names):
    """Expand names to an ordered list (requirements first, no duplicates)."""
    avail = PATCHES.get(profile, {})
    order = []

    def visit(n, stack=()):
        if n not in avail:
            raise KeyError("no patch %r for profile %s (available: %s)" % (n, profile, ", ".join(sorted(avail)) or "none"))
        if n in stack:
            raise ValueError("circular requires: %s" % " -> ".join(stack + (n,)))
        for r in avail[n].requires:
            visit(r, stack + (n,))
        if n not in order:
            order.append(n)

    for n in names:
        visit(n)
    return [avail[n] for n in order]
