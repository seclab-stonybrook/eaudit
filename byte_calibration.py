"""Paper-faithful serialized-byte calibration shared by daemon and calibrator."""
import math
import os
import stat

FIELDS = {
    'version', 'window_us', 'benign_max_bytes_per_cpu_sec',
    'benign_max_bytes_per_wall_sec', 'consumer_drain_bytes_per_wall_sec',
    'adversarial_max_bytes_per_wall_sec',
    'process_threshold_bytes_per_cpu_sec',
    'cgroup_threshold_bytes_per_wall_sec', 'ring_buffer_seconds'
}


def validate(values):
    if set(values) != FIELDS or str(values.get('version')) != '4':
        raise ValueError('version 4 paper calibration required; fields: ' +
                         ', '.join(sorted(FIELDS)))
    # 100 ms is the window the calibrator sampled rates over, not the interval
    # the controller decides on (--throttle-window-us, 4 ms by default). The two
    # are independent; a profile does not pin the controller's period.
    if int(values['window_us']) != 100000:
        raise ValueError('version-4 calibration requires 100000 us observation samples')
    b_cpu, b_wall, c_wall, a_wall, tp, tg = (float(values[k]) for k in (
        'benign_max_bytes_per_cpu_sec', 'benign_max_bytes_per_wall_sec',
        'consumer_drain_bytes_per_wall_sec',
        'adversarial_max_bytes_per_wall_sec',
        'process_threshold_bytes_per_cpu_sec',
        'cgroup_threshold_bytes_per_wall_sec'))
    if not all(math.isfinite(v) for v in
               (b_cpu, b_wall, c_wall, a_wall, tp, tg)):
        raise ValueError('all paper calibration rates must be finite')
    if not 0 < b_cpu < b_wall < c_wall < a_wall:
        raise ValueError('require B_MAX(cpu) < B_MAX*(wall) < C(wall) < A_MAX(wall)')
    if not math.isclose(tp, math.sqrt(b_cpu * c_wall), rel_tol=1e-6):
        raise ValueError('T_P must equal sqrt(B_MAX * C)')
    if not math.isclose(tg, math.sqrt(b_wall * c_wall), rel_tol=1e-6):
        raise ValueError('T_G must equal sqrt(B_MAX* * C)')
    seconds = float(values['ring_buffer_seconds'])
    if not math.isfinite(seconds) or seconds <= 0:
        raise ValueError('ring_buffer_seconds must be positive')
    return b_cpu, b_wall, c_wall, a_wall, tp, tg, seconds


def profile(benign_cpu, benign_wall, consumer_wall, adversarial_wall,
            ring_buffer_seconds=1.0):
    values = dict(
        version=4, window_us=100000,
        benign_max_bytes_per_cpu_sec=benign_cpu,
        benign_max_bytes_per_wall_sec=benign_wall,
        consumer_drain_bytes_per_wall_sec=consumer_wall,
        adversarial_max_bytes_per_wall_sec=adversarial_wall,
        process_threshold_bytes_per_cpu_sec=math.sqrt(benign_cpu * consumer_wall),
        cgroup_threshold_bytes_per_wall_sec=math.sqrt(benign_wall * consumer_wall),
        ring_buffer_seconds=ring_buffer_seconds)
    validate(values)
    return values


def load(path, enforce=False):
    # O_NOFOLLOW, and the checks below on the open fd rather than the path, so
    # the file cannot be swapped for a symlink or a fifo between check and read.
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    with os.fdopen(fd, 'r', encoding='ascii') as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError('calibration must be a regular file')
        # Under enforcement the thresholds decide who gets throttled, so anyone
        # who can rewrite the profile can switch the defense off. Refuse a
        # profile that is not root's.
        if enforce and (info.st_uid != 0 or info.st_mode & 0o022):
            raise ValueError('active calibration must be root-owned and not group/world writable')
        values = {}
        for number, raw in enumerate(source, 1):
            line = raw.split('#', 1)[0].strip()
            if not line:
                continue
            if '=' not in line:
                raise ValueError('line %d has no =' % number)
            key, value = (part.strip() for part in line.split('=', 1))
            if key in values:
                raise ValueError('duplicate field ' + key)
            values[key] = value
    return validate(values)


def serialize(values):
    validate(values)
    return ''.join('%s=%s\n' % (key, value) for key, value in values.items())
