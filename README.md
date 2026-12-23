# HPC Job Monitor

I built this desktop monitor at Imperial College London to see which simulation jobs were running, which were waiting and which had left the queue. It reads `qstat` over SSH, looks up the working directory of each new job with `qstat -f`, and keeps the last known queue between sessions.

### Try it offline

```sh
python3 job_monitor_local.py --demo
python3 job_monitor_keyboard_interactive.py --demo
python3 -m unittest -v test_monitor
```

The demo and tests use only the Python standard library. Both launchers run the same fictional example without opening a socket, displaying notifications or reading previous jobs. With Tk installed, `python3 job_monitor_local.py --preview` also opens a read-only sample window.

![Fictional jobs from the offline example](queue.svg)

The key distinction is between an empty queue and a failed check. Here is the output from the demo.

```text
Running: 2 active, 0 finished
Unrecognized qstat header. Keeping the previous queue.
Error: 2 active, 0 finished
Empty: 0 active, 2 finished
```

If SSH or the scheduler reports a failure, monitoring stops and the last valid queue stays intact. A successful empty result moves the previously observed jobs into history. “Finished” means the job left the queue. A failed or cancelled job can also disappear, and jobs that come and go between polls will be missed.

### Connect to a scheduler

Use only a login method and polling schedule allowed by your computing facility. The minimum interval in this app is 30 seconds. Each cycle makes one queue request and a separate lookup for each uncached job. Increase the interval if required and stop monitoring when you are done. Check the current [Imperial access instructions](https://icl-rcs-user-guide.readthedocs.io/en/latest/hpc/getting-started/using-ssh/) and your administrator’s guidance before using automated login.

1. Use Python 3 with Tk. Check with `python3 -m tkinter`. For Windows notifications install `plyer`. macOS uses its built-in notification service.
2. Verify the login host fingerprint against the facility's published key or with an administrator. Save the verified host in your SSH known hosts before connecting. Both launchers reject unknown or changed keys.
3. For a persistent connection, install `paramiko` with `python3 -m pip install paramiko` and run `python3 job_monitor_local.py`. For the OpenSSH launcher, run `python3 job_monitor_keyboard_interactive.py`. Its optional single password prompt requires `sshpass` and reads from a pipe. It opens a connection per command. Neither launcher handles multi-step MFA.
4. Enter the host and username. Use a password where permitted or leave it blank for configured key or agent authentication on systems that support it. Choose an interval, then select **Start Monitoring**. Select **Stop** to save history locally.

The parser expects two header lines and columns separated by tabs or at least two spaces. The expected fields are job ID, class, name, status and an optional comment. Sites using other PBS formats or schedulers need a matching parser. Test a saved sample before relying on alerts.

History stays in `current_jobs.json` and `finished_jobs.json` in the working directory. Use a private working directory per account and cluster. These files may contain job names, paths and scheduler comments. Keep them out of version control.
