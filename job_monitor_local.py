import sys
import shlex
import subprocess
if __name__ != "__main__" or sys.argv[1:] != ["--demo"]:
    import tkinter as tk
    from tkinter import ttk, messagebox
    if sys.argv[1:] != ["--preview"]:
        import paramiko
import threading
import time
import re
import json
from datetime import datetime
import os
import platform


if platform.system() == "Windows" and not (__name__ == "__main__" and sys.argv[1:] == ["--demo"]):
    from plyer import notification

class HPCJobMonitor:
    def __init__(self, root):
        self.root = root
        self.root.title("HPC Job Monitor")
        self.interval = 30
        self.running = False
        self.ssh = None
        self.previous_job_ids = set()
        self.finished_jobs = []
        self.job_info_cache = {}
        self.project_folder_cache = {}

        self.load_jobs_from_json()
        self.create_widgets()

    def create_widgets(self):
        creds_frame = ttk.LabelFrame(self.root, text="HPC SSH Login")
        creds_frame.pack(fill="x", padx=10, pady=5)

        ttk.Label(creds_frame, text="Hostname:").grid(row=0, column=0, sticky="e")
        self.host_entry = ttk.Entry(creds_frame, width=30)
        self.host_entry.grid(row=0, column=1, padx=5, pady=2)
        self.host_entry.insert(0, "hostname") # Edit: Put the hostname here

        ttk.Label(creds_frame, text="Username:").grid(row=1, column=0, sticky="e")
        self.user_entry = ttk.Entry(creds_frame, width=30)
        self.user_entry.grid(row=1, column=1, padx=5, pady=2)
        self.user_entry.insert(0, "username") # Edit: Put your username here

        ttk.Label(creds_frame, text="Password:").grid(row=2, column=0, sticky="e")
        self.pass_entry = ttk.Entry(creds_frame, width=30, show="*")
        self.pass_entry.grid(row=2, column=1, padx=5, pady=2)

        interval_frame = ttk.Frame(self.root)
        interval_frame.pack(fill="x", padx=10, pady=5)

        ttk.Label(interval_frame, text="Update interval (sec):").pack(side="left")
        self.interval_var = tk.StringVar(value=str(self.interval))
        self.interval_entry = ttk.Entry(interval_frame, width=5, textvariable=self.interval_var)
        self.interval_entry.pack(side="left", padx=5)

        self.start_button = ttk.Button(interval_frame, text="Start Monitoring", command=self.start_monitoring)
        self.start_button.pack(side="left", padx=10)

        self.stop_button = ttk.Button(interval_frame, text="Stop", command=self.stop_monitoring, state="disabled")
        self.stop_button.pack(side="left")

        clear_button = ttk.Button(interval_frame, text="Clear History", command=self.clear_history)
        clear_button.pack(side="right")

        self.last_updated_label = ttk.Label(self.root, text="Last Updated: N/A")
        self.last_updated_label.pack(pady=(0, 10))

        columns = ("Job ID", "Project Folder", "Comment", "Job Name", "Class", "Status")
        self.tree = ttk.Treeview(self.root, columns=columns, show="headings")
        for col in columns:
            self.tree.heading(col, text=col)
            self.tree.column(col, width=140, anchor="center")
        self.tree.pack(fill="both", expand=True, padx=10, pady=5)

        ttk.Label(self.root, text="Finished Jobs").pack(pady=(10, 0))
        self.finished_tree = ttk.Treeview(self.root, columns=columns, show="headings")
        for col in columns:
            self.finished_tree.heading(col, text=col)
            self.finished_tree.column(col, width=140, anchor="center")
        self.finished_tree.pack(fill="both", expand=True, padx=10, pady=5)

        style = ttk.Style(self.root)
        self.color_running = "#00AA00"
        self.color_queued = "#FFAA00"
        self.color_other = "#CC3300"
        self.color_finished = "#5599FF"

        self.tree.tag_configure("green", foreground=self.color_running)
        self.tree.tag_configure("orange", foreground=self.color_queued)
        self.tree.tag_configure("red", foreground=self.color_other)
        self.finished_tree.tag_configure("blue", foreground=self.color_finished)

        style.configure("Treeview",
                        background="black",
                        fieldbackground="black",
                        foreground="white",
                        font=('TkDefaultFont', 10))
        style.map("Treeview",
                  background=[('selected', '#0044AA')],
                  foreground=[('selected', 'white')])

    def start_monitoring(self):
        try:
            interval = int(self.interval_var.get())
            if interval < 30:
                messagebox.showerror("Error", "Interval should be at least 30 seconds.")
                return
            self.interval = interval
        except ValueError:
            messagebox.showerror("Error", "Invalid interval value.")
            return

        if not self.user_entry.get() or not self.host_entry.get():
            messagebox.showerror("Error", "Please enter hostname and username.")
            return

        try:
            self.create_ssh_session()
        except Exception as e:
            messagebox.showerror("SSH Error", f"Could not establish SSH connection:\n{e}")
            return

        self.running = True
        self.start_button.config(state="disabled")
        self.stop_button.config(state="normal")

        self.monitor_thread = threading.Thread(target=self.monitor_loop, daemon=True)
        self.monitor_thread.start()

    def stop_monitoring(self):
        self.running = False
        if self.ssh:
            self.ssh.close()
            self.ssh = None
        self.start_button.config(state="normal")
        self.stop_button.config(state="disabled")
        self.save_jobs_to_json()

    def clear_history(self):
        if messagebox.askyesno("Confirm", "Clear all job history?"):
            for f in ["current_jobs.json", "finished_jobs.json"]:
                try:
                    os.remove(f)
                except:
                    pass
            self.finished_jobs.clear()
            self.previous_job_ids.clear()
            self.job_info_cache.clear()
            self.project_folder_cache.clear()
            self.update_tree([])

    def create_ssh_session(self):
        client = paramiko.SSHClient()
        client.load_system_host_keys()
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
        password = self.pass_entry.get()
        try:
            client.connect(
                hostname=self.host_entry.get().strip(),
                username=self.user_entry.get().strip(),
                password=password or None,
                look_for_keys=not password,
                allow_agent=not password,
                timeout=60
            )
        except Exception:
            client.close()
            raise
        self.ssh = client

    def run_ssh_command(self, remote_command):
        if self.ssh is None:
            raise RuntimeError("SSH session not established")
        # Read both streams together to avoid a full stderr buffer blocking stdout.
        channel = self.ssh.get_transport().open_session(timeout=30)
        try:
            channel.settimeout(30)
            channel.set_combine_stderr(True)
            channel.exec_command("bash -l -c " + shlex.quote(remote_command))
            with channel.makefile("rb") as stream:
                output = stream.read().decode()
            code = channel.recv_exit_status()
            if code != 0:
                raise RuntimeError(f"Queue command failed (exit {code}). Check the login and scheduler.")
            return output
        finally:
            channel.close()

    def run_qstat(self):
        return self.run_ssh_command("qstat")

    def get_project_folder(self, job_id):
        if job_id in self.project_folder_cache:
            return self.project_folder_cache[job_id]
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.\[\]-]*", job_id):
            raise ValueError("Unexpected scheduler job ID.")
        output = self.run_ssh_command("qstat -f " + shlex.quote(job_id))
        match = re.search(r'PBS_O_WORKDIR=(.*)', output)
        if match:
            folder = match.group(1).strip()
            username = self.user_entry.get().strip()
            prefix = f"/rds/general/user/{username}/"
            if folder.startswith(prefix):
                folder = folder[len(prefix):]
            folder = folder.rstrip(",")
            self.project_folder_cache[job_id] = folder
            return folder
        return "Unknown"

    def parse_qstat(self, output):
        lines = output.strip().splitlines()
        jobs = []
        if not lines:
            return jobs
        # Imperial-style tables start with two header lines. Reject a banner,
        # an incomplete header or any malformed row instead of inferring exits.
        if (len(lines) < 2 or not re.search(r"\bjob[ _-]*id\b", " ".join(lines[:2]), re.I)
                or not (re.fullmatch(r"[-=+ |\t]+", lines[1]) or re.search(r"\bjob[ _-]*id\b", lines[1], re.I))):
            raise ValueError("Unrecognized qstat header. Keeping the previous queue.")
        for line in lines[2:]:
            if not line.strip():
                continue
            parts = re.split(r"\s{2,}|\t+", line.strip())
            if len(parts) < 4 or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.\[\]-]*", parts[0]):
                raise ValueError("Unrecognized qstat row. Keeping the previous queue.")
            job_id, job_class, job_name, status = parts[:4]
            comment = " ".join(parts[4:])
            project_folder = self.get_project_folder(job_id)
            jobs.append({
                "Job ID": job_id,
                "Class": job_class,
                "Job Name": job_name,
                "Status": status,
                "Comment": comment,
                "Project Folder": project_folder
            })
        return jobs

    def notify_job_finished(self, job):
        message = f"Job {job.get('Job ID', '')} finished ({job.get('Job Name', '')})"
        if platform.system() == "Darwin":
            subprocess.call(["osascript", "-e", "on run argv", "-e",
                             'display notification (item 1 of argv) with title "HPC Job Monitor"',
                             "-e", "end run", "--", message])
        elif platform.system() == "Windows":
            notification.notify(title="HPC Job Monitor", message=message, timeout=5)


    def update_tree(self, jobs):
        def color_for_status(status, finished=False):
            s = status.lower()
            if finished:
                return "blue"
            if "running" in s:
                return "green"
            elif "queued" in s:
                return "orange"
            else:
                return "red"

        current_job_ids = set(job["Job ID"] for job in jobs)
        for job in jobs:
            self.job_info_cache[job["Job ID"]] = job.copy()

        newly_finished_ids = self.previous_job_ids - current_job_ids
        now = datetime.now()

        for finished_id in newly_finished_ids:
            if finished_id not in [fj["Job ID"] for fj in self.finished_jobs]:
                finished_job = self.job_info_cache.get(finished_id)
                if finished_job:
                    finished_job = finished_job.copy()
                    finished_job["Status"] = "Finished"
                    old_comment = finished_job.get("Comment", "").strip().lower()
                    finished_time_str = now.strftime('%Y-%m-%d %H:%M')
                    if "seconds" in old_comment:
                        finished_job["Comment"] = f"Completed {finished_time_str}"
                    else:
                        finished_job["Comment"] = f"Recorded Finished {finished_time_str}"
                    self.finished_jobs.append(finished_job)
                    self.notify_job_finished(finished_job)
        self.finished_jobs = [fj for fj in self.finished_jobs if fj["Job ID"] not in current_job_ids]
        self.previous_job_ids = current_job_ids

        def gui_update():
            self.tree.delete(*self.tree.get_children())
            for job in jobs:
                color = color_for_status(job.get("Status", ""))
                self.tree.insert("", "end", values=(
                    job.get("Job ID", ""),
                    job.get("Project Folder", "Unknown"),
                    job.get("Comment", ""),
                    job.get("Job Name", ""),
                    job.get("Class", ""),
                    job.get("Status", "")
                ), tags=(color,))

            self.finished_tree.delete(*self.finished_tree.get_children())
            for job in self.finished_jobs:
                color = color_for_status(job.get("Status", ""), finished=True)
                self.finished_tree.insert("", "end", values=(
                    job.get("Job ID", ""),
                    job.get("Project Folder", "Unknown"),
                    job.get("Comment", ""),
                    job.get("Job Name", ""),
                    job.get("Class", ""),
                    job.get("Status", "")
                ), tags=(color,))

            self.last_updated_label.config(text=f"Last Updated: {datetime.now().strftime('%H:%M:%S')}")

        self.root.after(0, gui_update)

    def monitor_loop(self):
        worker = threading.current_thread()
        while self.running and self.monitor_thread is worker:
            start_time = time.time()
            try:
                output = self.run_qstat()
                jobs = self.parse_qstat(output)
                if self.running and self.monitor_thread is worker:
                    self.update_tree(jobs)
            except Exception as e:
                if not self.running or self.monitor_thread is not worker:
                    return
                self.show_error(f"Error: {e}")
                self.stop_monitoring()
                return
            time.sleep(max(0, self.interval - (time.time() - start_time)))

    def show_error(self, message):
        def show():
            messagebox.showerror("Error", message)
        self.root.after(0, show)

    def save_jobs_to_json(self):
        with open("current_jobs.json", "w") as f:
            json.dump([job for key, job in self.job_info_cache.items()
                       if key in self.previous_job_ids], f, indent=2)
        with open("finished_jobs.json", "w") as f:
            json.dump(self.finished_jobs, f, indent=2)

    def load_jobs_from_json(self):
        if os.path.exists("finished_jobs.json"):
            with open("finished_jobs.json") as f:
                self.finished_jobs = json.load(f)
        if os.path.exists("current_jobs.json"):
            with open("current_jobs.json") as f:
                old_jobs = json.load(f)
                self.previous_job_ids = set(job["Job ID"] for job in old_jobs)
                for job in old_jobs:
                    self.job_info_cache[job["Job ID"]] = job


def demo():
    """Exercise the real parser and history transitions with no network, GUI or files."""
    from unittest.mock import Mock
    app = HPCJobMonitor.__new__(HPCJobMonitor)
    app.root = Mock()
    app.previous_job_ids, app.finished_jobs, app.job_info_cache = set(), [], {}
    app.project_folder_cache = {"101.demo": "wave", "102.demo": "grid"}
    app.notify_job_finished = Mock()
    header = "Job ID    Class    Job Name    Status    Comment\n" + "-" * 54 + "\n"
    rows = "101.demo  batch    wave-01     Running   300 seconds\n102.demo  short    grid-02     Queued    Waiting"
    for label, output in (("Running", header + rows), ("Error", "Scheduler unavailable"),
                          ("Empty", header)):
        try:
            app.update_tree(app.parse_qstat(output))
        except ValueError as exc:
            print(exc)
        print(f"{label}: {len(app.previous_job_ids)} active, {len(app.finished_jobs)} finished")
    return app


if __name__ == "__main__":
    if sys.argv[1:] == ["--demo"]:
        demo()
        sys.exit(0)
    root = tk.Tk()
    if sys.argv[1:] == ["--preview"]:
        # Isolated view. Never read or update a user's saved queue.
        app = HPCJobMonitor.__new__(HPCJobMonitor)
        app.load_jobs_from_json = lambda: None
        app.notify_job_finished = lambda job: None
        app.start_monitoring = app.stop_monitoring = app.clear_history = lambda: None
        app.__init__(root)
        app.root.title("HPC Job Monitor • Offline preview")
        app.host_entry.delete(0, "end")
        app.host_entry.insert(0, "compute.example")
        app.user_entry.delete(0, "end")
        app.user_entry.insert(0, "demo")
        for widget in (app.host_entry, app.user_entry, app.pass_entry,
                       app.interval_entry, app.start_button):
            widget.config(state="disabled")
        app.tree.config(height=4)
        app.finished_tree.config(height=3)
        app.project_folder_cache = {"101.demo": "wave", "102.demo": "grid", "100.demo": "wave"}
        header = "Job ID    Class    Job Name    Status    Comment\n" + "-" * 54 + "\n"
        rows = "101.demo  batch    wave-01     Running   300 seconds\n102.demo  short    grid-02     Queued    Waiting"
        app.update_tree(app.parse_qstat(header + rows + "\n100.demo  batch    wave-00     Running   20 seconds"))
        app.update_tree(app.parse_qstat(header + rows))
    else:
        app = HPCJobMonitor(root)
    root.mainloop()
