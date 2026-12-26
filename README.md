# HPC Job Monitor

In June 2025, while I was at Imperial College London, I ran simulations on the college’s computing cluster. To see whether a simulation had started, I’d log in over SSH and run `qstat`. Once the job left the queue, it disappeared from that list altogether.

I wrote this desktop app so I could leave it running while I worked on something else. It shows me which jobs are queued, which are running and which have left the queue. I use `qstat -f` to get the directory I launched each job from, which is particularly useful when several runs have the same name.

### Try it offline

```sh
python3 job_monitor_local.py --demo
python3 job_monitor_keyboard_interactive.py --demo
python3 -m unittest -v test_monitor
```

Both scripts use the same two fictional jobs. You can run the demo and tests with the Python standard library alone. They won’t connect to a cluster, send notifications or read your job history. If you have Tk installed, run `python3 job_monitor_local.py --preview` to open the sample window.

![Fictional jobs from the offline example](queue.svg)

Watch what happens when the second check fails.

```text
Running: 2 active, 0 finished
Unrecognized qstat header. Keeping the previous queue.
Error: 2 active, 0 finished
Empty: 0 active, 2 finished
```

Both jobs stay on the list after the error. Only when the scheduler returns a valid empty queue do they move into history. On a real connection, the monitor stops after a failed check and keeps the last queue it could read. You can restart it once the connection is working again.

“Finished” means the job left the queue. It may have succeeded, failed or been cancelled. The monitor also misses jobs that start and finish between checks.

### Connect to a scheduler

Use only a login method and polling schedule allowed by your computing facility. The minimum interval in this app is 30 seconds. Each cycle makes one queue request and a separate lookup for each uncached job. Increase the interval if required and stop monitoring when you are done. Check the current [Imperial access instructions](https://icl-rcs-user-guide.readthedocs.io/en/latest/hpc/getting-started/using-ssh/) and your administrator’s guidance before using automated login.

1. Use Python 3 with Tk. Check with `python3 -m tkinter`. For Windows notifications install `plyer`. macOS uses its built-in notification service.
2. Verify the login host fingerprint against the facility's published key or with an administrator. Save the verified host in your SSH known hosts before connecting. Both launchers reject unknown or changed keys.
3. For a persistent connection, install `paramiko` with `python3 -m pip install paramiko` and run `python3 job_monitor_local.py`. For the OpenSSH launcher, run `python3 job_monitor_keyboard_interactive.py`. Its optional single password prompt requires `sshpass` and reads from a pipe. It opens a connection per command. Neither launcher handles multi-step MFA.
4. Enter the host and username. Use a password where permitted or leave it blank for configured key or agent authentication on systems that support it. Choose an interval, then select **Start Monitoring**. Select **Stop** to save history locally.

The parser expects two header lines and columns separated by tabs or at least two spaces. The expected fields are job ID, class, name, status and an optional comment. Sites using other PBS formats or schedulers need a matching parser. Test a saved sample before relying on alerts.

History stays in `current_jobs.json` and `finished_jobs.json` in the working directory. Use a private working directory per account and cluster. These files may contain job names, paths and scheduler comments. Keep them out of version control.
