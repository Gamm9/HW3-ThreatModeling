"""Illustrative authorization policy for fictional documents, not network exploits."""
RANK = {'none':0, 'reader':1, 'editor':2, 'owner':3}


def _valid(access):
    if any(v not in RANK for v in access.values()):
        raise ValueError('Unknown abstract role')


def permits(access, requirements):
    """All required roles must be present on their respective fictional objects."""
    _valid(access); _valid(requirements)
    return all(RANK[access.get(k,'none')] >= RANK[v] for k,v in requirements.items())


def apply_authorized_change(access, requirements, granted):
    """Apply an explicitly supplied authorized change and preserve other access."""
    _valid(granted)
    if not permits(access,requirements):
        raise ValueError('Authorization condition not satisfied')
    result = dict(access)
    for k,v in granted.items():
        if RANK[v] > RANK[result.get(k,'none')]:
            result[k] = v
    return result
