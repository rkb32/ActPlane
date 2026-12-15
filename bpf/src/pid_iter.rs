//! Initial-namespace pids for the Linux 5.10-6.0 engine.
//!
//! The legacy engine keys its maps by `bpf_get_current_pid_tgid()`, which is the
//! pid in the initial PID namespace. A runtime inside a child namespace (WSL2,
//! containers) only knows namespace pids, so the pids it seeds must be translated
//! first. The 6.1+ engine translates in the kernel (`pidns.bpf.h`) and never
//! reaches this code.

use std::fs::File;
use std::io::{self, BufRead, BufReader};

use aya::programs::Iter;
use aya::{Btf, Ebpf};

#[repr(align(8))]
struct Aligned<T: ?Sized>(T);
static OBJECT: &Aligned<[u8]> =
    &Aligned(*include_bytes!(concat!(env!("OUT_DIR"), "/pid_iter.bpf.o")));

fn fail(what: &str, e: &dyn std::fmt::Display) -> io::Error {
    io::Error::other(format!("pid iterator: {what}: {e}"))
}

/// The initial-namespace pid of each process in `pids`, in order. `ns` is the
/// nsfs inode of the caller's PID namespace (`runtime_pidns_ino()`).
///
/// One task walk covers every pid, so this runs once, before the engine starts
/// following any process: no cache is needed and the pid cannot be reused
/// in between.
pub(crate) fn initial_pids(ns: u32, pids: &[i32]) -> io::Result<Vec<i32>> {
    let rows = read_rows()?;
    let found = map_pids(rows, ns, pids)?;
    pids.iter()
        .zip(found)
        .map(|(&pid, kernel)| {
            kernel.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("pid {pid} is not a live process in PID namespace pid:[{ns}]"),
                )
            })
        })
        .collect()
}

fn read_rows() -> io::Result<BufReader<File>> {
    let mut bpf = Ebpf::load(&OBJECT.0).map_err(|e| fail("load object", &e))?;
    let btf = Btf::from_sys_fs().map_err(|e| fail("read kernel BTF", &e))?;
    let program: &mut Iter = bpf
        .program_mut("dump_pids")
        .ok_or_else(|| io::Error::other("pid iterator: program missing"))?
        .try_into()
        .map_err(|e| fail("program type", &e))?;
    program.load("task", &btf).map_err(|e| fail("load", &e))?;
    let id = program.attach().map_err(|e| fail("attach", &e))?;
    let link = program.take_link(id).map_err(|e| fail("link", &e))?;
    // Opening the iterator walks the tasks as the opener, whose namespace level
    // decides which pid column is printed.
    let file = link.into_file().map_err(|e| fail("open", &e))?;
    Ok(BufReader::new(file))
}

/// Rows are `<kernel pid> <pid at the reader's level> <ns inode>`. The inode
/// check drops processes of sibling namespaces that reuse the same number.
fn map_pids(rows: impl BufRead, ns: u32, pids: &[i32]) -> io::Result<Vec<Option<i32>>> {
    let mut out = vec![None; pids.len()];
    for row in rows.lines() {
        let row = row?;
        let mut fields = row.split_ascii_whitespace();
        let kernel = fields.next().and_then(|f| f.parse::<i32>().ok());
        let local = fields.next().and_then(|f| f.parse::<i32>().ok());
        let inode = fields.next().and_then(|f| f.parse::<u32>().ok());
        if let (Some(kernel), Some(local), Some(inode)) = (kernel, local, inode) {
            if inode == ns {
                for (slot, &pid) in out.iter_mut().zip(pids) {
                    if pid == local {
                        *slot = Some(kernel);
                    }
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::map_pids;

    #[test]
    fn matches_pid_and_namespace() {
        let rows = b"900 5 111\n2553 5 222\n2554 6 222\n" as &[u8];
        let found = map_pids(rows, 222, &[5, 6, 7]).unwrap();
        assert_eq!(found, [Some(2553), Some(2554), None]);
    }
}
