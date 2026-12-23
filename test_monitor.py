"""Regression tests with synthetic queues, fake widgets and offline SSH transports."""
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import MagicMock, Mock, patch

with patch.dict(sys.modules, {key: MagicMock() for key in ("tkinter", "paramiko", "plyer")}):
    import job_monitor_local as local
    import job_monitor_keyboard_interactive as keyboard

HEADER = "Job ID    Class    Job Name    Status    Comment\n----------------------------------------------------\n"
ACTIVE = HEADER + "101.demo  batch    wave-01     Running   300 seconds\n"
BOTH = (local, keyboard)


def instance(module):
    app = module.HPCJobMonitor.__new__(module.HPCJobMonitor)
    app.root = Mock()
    app.previous_job_ids = set()
    app.finished_jobs = []
    app.job_info_cache = {}
    app.project_folder_cache = {"101.demo": "wave"}
    app.notify_job_finished = Mock()
    app.user_entry = Mock(get=Mock(return_value="demo"))
    app.host_entry = Mock(get=Mock(return_value="compute.example"))
    app.pass_entry = Mock(get=Mock(return_value="demo value"))
    app.ssh = MagicMock()
    return app


class MonitorTests(unittest.TestCase):
    def test_valid_empty_and_reappearing_jobs(self):
        for module in BOTH:
            for empty in ("", HEADER):
                app = instance(module)
                app.update_tree(app.parse_qstat(ACTIVE))
                app.update_tree(app.parse_qstat(empty))
                app.update_tree(app.parse_qstat(empty))
                self.assertEqual(app.finished_jobs[0]["Status"], "Finished")
                app.notify_job_finished.assert_called_once()
                app.update_tree(app.parse_qstat(ACTIVE))
                self.assertEqual(app.finished_jobs, [])

    def test_failed_poll_does_not_finish_jobs(self):
        for module in BOTH:
            app = instance(module)
            app.update_tree(app.parse_qstat(ACTIVE))
            app.running = True
            app.monitor_thread = threading.current_thread()
            app.stop_monitoring = Mock()
            app.show_error = Mock()
            channel = app.ssh.get_transport.return_value.open_session.return_value
            channel.makefile.return_value.__enter__.return_value.read.return_value = b""
            channel.recv_exit_status.return_value = 1
            with patch.object(module.subprocess, "run", return_value=Mock(returncode=1, stdout="", stderr="error")):
                app.monitor_loop()
            app.show_error.assert_called_once()
            app.stop_monitoring.assert_called_once()
            self.assertEqual(app.previous_job_ids, {"101.demo"})
            app.notify_job_finished.assert_not_called()

    def test_bad_or_partial_output(self):
        for module in BOTH:
            app = instance(module)
            for output in ("Unauthorized", "Error\nTry later", ACTIVE + "truncated", HEADER + "bad$id  batch  v  Running"):
                with self.assertRaises(ValueError):
                    app.parse_qstat(output)
            with self.assertRaises(ValueError):
                app.get_project_folder("-invalid")
            app.ssh.get_transport.assert_not_called()

    def test_folder_and_optional_comment(self):
        for module in BOTH:
            app = instance(module)
            app.run_ssh_command = Mock(return_value="    PBS_O_WORKDIR=/rds/general/user/demo/run42,\n")
            rows = app.parse_qstat(HEADER + "102[2].demo  short  array  Queued")
            self.assertEqual(rows[0]["Project Folder"], "run42")
            self.assertEqual(rows[0]["Comment"], "")
            app.run_ssh_command.assert_called_once_with("qstat -f '102[2].demo'")

    def test_history_on_restart(self):
        for module in BOTH:
            app = instance(module)
            app.update_tree(app.parse_qstat(ACTIVE))
            original = os.getcwd()
            with tempfile.TemporaryDirectory() as folder:
                try:
                    os.chdir(folder)
                    app.save_jobs_to_json()
                    other = instance(module)
                    other.load_jobs_from_json()
                    self.assertEqual(other.previous_job_ids, {"101.demo"})
                    other.update_tree([])
                    other.save_jobs_to_json()
                    self.assertEqual(json.loads(Path("current_jobs.json").read_text()), [])
                    self.assertEqual(len(json.loads(Path("finished_jobs.json").read_text())), 1)
                finally:
                    os.chdir(original)

    def test_paramiko_verification_and_result(self):
        app = instance(local)
        app.create_ssh_session()
        app.ssh.load_system_host_keys.assert_called_once()
        app.ssh.set_missing_host_key_policy.assert_called_once_with(local.paramiko.RejectPolicy.return_value)
        channel = app.ssh.get_transport.return_value.open_session.return_value
        channel.recv_exit_status.return_value = 0
        channel.makefile.return_value.__enter__.return_value.read.return_value = ACTIVE.encode()
        self.assertEqual(app.run_qstat(), ACTIVE)
        channel.close.assert_called_once()

    def test_openssh_password_and_agent(self):
        app = instance(keyboard)
        with patch.object(keyboard.subprocess, "run", return_value=Mock(returncode=0, stdout=ACTIVE, stderr="")) as run:
            self.assertEqual(app.run_qstat(), ACTIVE)
            args, kwargs = run.call_args
            self.assertIn("StrictHostKeyChecking=yes", args[0])
            self.assertNotIn("demo value", " ".join(args[0]))
            self.assertEqual(kwargs["input"], "demo value\n")
            self.assertEqual(args[0][:3], ["sshpass", "-d", "0"])
            app.pass_entry.get.return_value = ""
            app.run_qstat()
            self.assertIn("BatchMode=yes", run.call_args[0][0])
            self.assertNotIn("sshpass", run.call_args[0][0])
            app.host_entry.get.return_value = "-invalid"
            with self.assertRaises(ValueError):
                app.run_qstat()

    def test_notification_uses_data_argument(self):
        for module in BOTH:
            app = instance(module)
            with patch.object(module.platform, "system", return_value="Darwin"), patch.object(module.subprocess, "call") as send:
                module.HPCJobMonitor.notify_job_finished(app, {"Job Name": 'wave "run"'})
                command = send.call_args[0][0]
                self.assertNotIn("wave", " ".join(command[:-1]))
                self.assertIn('wave "run"', command[-1])


if __name__ == "__main__":
    unittest.main()
