use std::{io, mem::size_of, time::Duration};
use windows_sys::Win32::{
    Foundation::FILETIME,
    System::{
        ProcessStatus::{
            GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
        },
        Threading::{GetCurrentProcess, GetProcessTimes},
    },
};

pub fn print(elapsed: Duration) -> io::Result<()> {
    let mut counters: PROCESS_MEMORY_COUNTERS_EX = unsafe { std::mem::zeroed() };
    counters.cb = size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
    let mut created: FILETIME = unsafe { std::mem::zeroed() };
    let mut exited = created;
    let mut kernel = created;
    let mut user = created;
    // SAFETY: pseudo-handle to this process and correctly sized output buffers.
    let handle = unsafe { GetCurrentProcess() };
    if unsafe {
        GetProcessMemoryInfo(
            handle,
            (&raw mut counters).cast::<PROCESS_MEMORY_COUNTERS>(),
            counters.cb,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if unsafe { GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let seconds = |ft: FILETIME| {
        ((u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)) as f64 / 10_000_000.0
    };
    let elapsed = elapsed.as_secs_f64();
    let cores = std::thread::available_parallelism()?.get();
    let cpu = (seconds(kernel) + seconds(user)) / elapsed / cores as f64 * 100.0;
    println!("Elapsed: {elapsed:.3}s; collector CPU: {cpu:.3}% of {cores} logical processors");
    println!(
        "Collector working set: {:.2} MiB; peak working set: {:.2} MiB; private bytes: {:.2} MiB",
        counters.WorkingSetSize as f64 / 1048576.0,
        counters.PeakWorkingSetSize as f64 / 1048576.0,
        counters.PrivateUsage as f64 / 1048576.0
    );
    Ok(())
}
