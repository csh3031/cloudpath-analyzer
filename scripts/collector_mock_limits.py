"""Fixed synthetic worker resource ceilings, independently observed by parent.
Not whole-tree containment, a memory accounting guarantee, or live admission.
"""
import resource
from pathlib import Path

# Hard and soft ceilings for the fixed mock, not sized for a real Collector.
LIMITS = (
    ('Max cpu time', resource.RLIMIT_CPU, 5, 'seconds'),
    ('Max file size', resource.RLIMIT_FSIZE, 1024 * 1024, 'bytes'),
    ('Max core file size', resource.RLIMIT_CORE, 0, 'bytes'),
    ('Max open files', resource.RLIMIT_NOFILE, 64, 'files'),
    ('Max address space', resource.RLIMIT_AS, 256 * 1024 * 1024, 'bytes'),
)


def install():
    # Never loosen inherited restrictions; reject incompatible environments.
    for _, key, ceiling, _ in LIMITS:
        soft, hard = resource.getrlimit(key)
        if any(v != resource.RLIM_INFINITY and v < ceiling for v in (soft, hard)):
            raise RuntimeError('MOCK_RESOURCE_INHERITED_LIMIT')
    for _, key, ceiling, _ in LIMITS:
        resource.setrlimit(key, (ceiling, ceiling))
        if resource.getrlimit(key) != (ceiling, ceiling):
            raise RuntimeError('MOCK_RESOURCE_LIMIT_NOT_INSTALLED')


def verify_text(text):
    lines = text.splitlines()
    if not lines or lines[0].split() != ['Limit', 'Soft', 'Limit', 'Hard', 'Limit', 'Units']:
        raise RuntimeError('MOCK_RESOURCE_OBSERVATION_INVALID')
    result = {}
    for name, _, ceiling, units in LIMITS:
        matches = [line[len(name):].split() for line in lines[1:]
                   if line.startswith(name + ' ')]
        if matches != [[str(ceiling), str(ceiling), units]]:
            raise RuntimeError('MOCK_RESOURCE_LIMIT_MISMATCH')
        result[name] = ceiling
    return result


def observe(pid):
    if type(pid) is not int or pid <= 0:
        raise RuntimeError('MOCK_RESOURCE_PID_INVALID')
    try:
        text = (Path('/proc') / str(pid) / 'limits').read_text(encoding='ascii')
    except (OSError, UnicodeError):
        raise RuntimeError('MOCK_RESOURCE_OBSERVATION_UNAVAILABLE') from None
    return verify_text(text)
