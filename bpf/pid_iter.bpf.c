// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/*
 * Task iterator that maps pids between PID namespaces, for the Linux
 * 5.10-6.0 engine (which keys its maps by initial-namespace pids).
 *
 * A runtime inside a child namespace (WSL2, containers) only knows its own
 * namespace's pids. The iterator prints one row per process:
 *
 *   <initial-ns pid> <pid at the reader's namespace level> <ns inode>
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

SEC("iter/task")
int dump_pids(struct bpf_iter__task *ctx)
{
	struct seq_file *seq = ctx->meta->seq;
	struct task_struct *task = ctx->task;
	struct task_struct *reader;
	struct upid up = {};
	struct pid *pid;
	unsigned int level;
	unsigned long off;

	/* One row per process: skip non-leader threads. */
	if (!task || task->pid != task->tgid)
		return 0;

	reader = (struct task_struct *)bpf_get_current_task();
	level = BPF_CORE_READ(reader, thread_pid, level);
	pid = task->thread_pid;
	/* A process above the reader's level is not visible to it. */
	if (!pid || level > pid->level || level >= 32)
		return 0;

	off = bpf_core_field_offset(struct pid, numbers) +
	      level * bpf_core_type_size(struct upid);
	if (bpf_probe_read_kernel(&up, sizeof(up), (void *)pid + off))
		return 0;

	BPF_SEQ_PRINTF(seq, "%d %d %u\n", task->tgid, up.nr,
		       BPF_CORE_READ(up.ns, ns.inum));
	return 0;
}
