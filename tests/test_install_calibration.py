"""Exercise the calibration transaction without provisioning a host."""
from pathlib import Path
import subprocess
import tempfile
import unittest

REPO = Path(__file__).resolve().parent.parent


class InstallCalibrationTests(unittest.TestCase):
    def run_transaction(self, exit_code, active_valid=True, active_fallback=False, body=None):
        """Run install.sh's calibration block (or `body`) with host actions stubbed."""
        if body is None:
            source = (REPO / 'install.sh').read_text()
            start = source.index('if [[ -n $calibration_source ]]; then')
            end = source.index('\ncheck_host\n', start)
            body = source[start:end]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'eval').mkdir()
            calibrator = root / 'eval/calibrate_ring'
            calibrator.write_text('#!/bin/bash\necho measured >> "$REPO/calls"\n'
                                  f'exit {exit_code}\n')
            calibrator.chmod(0o755)
            prefix = f'''set -euo pipefail
REPO=$1
calibrate=1
calibration_source=''
export REPO
source {REPO / 'scripts/calibration_common.sh'}
active_calibration_valid() {{ return {0 if active_valid else 1}; }}
active_calibration_is_fallback() {{ return {0 if active_fallback else 1}; }}
install_calibration() {{ echo "installed $(basename "$1")" >> "$REPO/calls"; }}
'''
            result = subprocess.run(['bash', '-c', prefix + body, 'test', str(root)],
                                    capture_output=True, text=True)
            calls = (root / 'calls').read_text() if (root / 'calls').exists() else ''
            return result, calls.splitlines()

    def test_explicit_calibration_remeasures_existing_valid_profile(self):
        result, calls = self.run_transaction(0)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls[0], 'measured')
        self.assertTrue(calls[1].startswith('installed tmp'), calls)

    def test_failure_keeps_a_previously_measured_profile_and_continues(self):
        result, calls = self.run_transaction(1)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, ['measured'])
        self.assertIn('keeping the previously measured profile', result.stderr)

    def test_failure_without_a_profile_installs_the_fallback_and_continues(self):
        result, calls = self.run_transaction(1, active_valid=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, ['measured', 'installed eprov-ring-v4.fallback.calibration'])
        self.assertIn('installing the bundled fallback profile', result.stderr)

    def test_suite_runner_does_not_remeasure_an_active_profile(self):
        result, calls = self.run_transaction(0, active_fallback=True,
                                             body='calibrate_or_fallback 0\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, [])
        self.assertIn('bundled fallback profile is active', result.stderr)

    def test_suite_runner_measures_when_no_profile_is_active(self):
        result, calls = self.run_transaction(0, active_valid=False,
                                             body='calibrate_or_fallback 0\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls[0], 'measured')


if __name__ == '__main__':
    unittest.main()
